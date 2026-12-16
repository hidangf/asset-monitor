import csv, io, ipaddress, json
from datetime import datetime, timedelta
from urllib.parse import quote_plus, urlsplit
from fastapi import Depends, FastAPI, Form, Request, HTTPException, UploadFile, File
from fastapi.responses import (
    HTMLResponse,
    RedirectResponse,
    Response,
    PlainTextResponse,
)
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from .db import get_db, SessionLocal, initialize_database
from .models import (
    Asset,
    Finding,
    Software,
    Vulnerability,
    WebObservation,
    AuditEvent,
    AssetConnection,
    AuditRun,
    AssetSecret,
    Remediation,
    AuditSoftware,
    CpeRule,
    CpeBounds,
    CveConfiguration,
    Evidence,
    SupplierAssessment,
)
from .analysis import analyze
from .queue import ordered, cvss_value
from .evidence_import import import_snapshot
from .web_safe import check
from .inventory_import import load_payload
from .nvd_import import import_payload
from .supplier_assessment_import import import_payload as import_supplier_assessments
from .audit import record
from .collect import collect_ssh, collect_wmi, check_port
from .secrets_store import encrypt, decrypt
from .system_view import present, os_family
from .curated_catalog import seed

app = FastAPI(title="Asset Monitor", version="2.1")
initialize_database()
app.mount("/static", StaticFiles(directory="app/static"), name="static")
tpl = Jinja2Templates(directory="app/templates")


def safe_http_url(value):
    if not isinstance(value, str):
        return None
    parsed = urlsplit(value)
    return value if parsed.scheme in ('http', 'https') and parsed.netloc else None


def csv_cell(value):
    value = '' if value is None else str(value)
    return "'" + value if value.startswith(('=', '+', '-', '@')) else value


class SafeCsvWriter:
    def __init__(self, writer):
        self.writer = writer

    def writerow(self, row):
        self.writer.writerow([csv_cell(value) for value in row])


tpl.env.globals['safe_http_url'] = safe_http_url


def clean_ssh_fingerprint(value):
    return value.strip() or None if isinstance(value, str) else None


INVENTORY_METHODS = ('ssh', 'wmi', 'verified-import')
INVENTORY_STALE_AFTER = timedelta(days=30)


def audit_payload(audit):
    try:
        return json.loads(audit.details)
    except (TypeError, ValueError):
        return {}


def inventory_status(audits):
    """Return the latest attempt and complete inventory snapshot for an asset."""
    latest_attempt = audits[0] if audits else None
    latest_inventory = next(
        (
            audit
            for audit in audits
            if audit.status == 'success'
            and audit.method in INVENTORY_METHODS
            and audit_payload(audit).get('inventory_snapshot') is True
        ),
        None,
    )
    state = 'missing'
    if latest_inventory:
        state = (
            'stale'
            if datetime.utcnow() - latest_inventory.created_at > INVENTORY_STALE_AFTER
            else 'current'
        )
    return {
        'latest_attempt': latest_attempt,
        'latest_inventory': latest_inventory,
        'state': state,
    }


def connection_issue(connection):
    if not connection:
        return 'Подключение не настроено: выберите способ проверки в карточке актива.'
    if connection.connection_type == 'ssh' and not connection.username:
        return 'Для SSH укажите имя пользователя в настройках подключения.'
    return None


def allowed_request(request):
    try:
        host = urlsplit(str(request.url))
        source = request.headers.get('origin') or request.headers.get('referer')
        if host.hostname not in ('127.0.0.1', 'localhost', '::1'):
            return False
        if request.method in ('GET', 'HEAD', 'OPTIONS'):
            return True
        if not source or source == 'null':
            return False
        origin = urlsplit(source)
        return (
            origin.scheme == host.scheme
            and origin.hostname == host.hostname
            and (origin.port or (443 if origin.scheme == 'https' else 80))
            == (host.port or (443 if host.scheme == 'https' else 80))
        )
    except ValueError:
        return False


@app.middleware('http')
async def protect_local_app(request: Request, call_next):
    if not allowed_request(request):
        return PlainTextResponse(
            'Запрос отклонён: откройте приложение по локальному адресу и повторите действие.',
            status_code=403,
        )
    return await call_next(request)


@app.on_event('startup')
def load_catalog():
    db = SessionLocal()
    try:
        seed(db)
    finally:
        db.close()


@app.get("/", response_class=HTMLResponse)
def home(request: Request, db: Session = Depends(get_db)):
    findings, queue_details = ordered(db, include_negative=True)
    summary = {
        "assets": db.query(Asset).count(),
        "software": db.query(Software).count(),
        "cves": db.query(Vulnerability).count(),
        "confirmed": sum(x.status == "confirmed" for x in findings),
        "not_affected": sum(x.status == "not_affected" for x in findings),
        "insufficient_data": sum(x.status == "insufficient_data" for x in findings),
        "assets_with_software": db.query(Software.asset_id).distinct().count(),
    }
    latest_analysis = (
        db.query(AuditEvent).filter_by(event_type='analysis_run')
        .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc()).first()
    )
    try:
        latest_analysis_coverage = json.loads(latest_analysis.details) if latest_analysis else {}
    except (TypeError, ValueError):
        latest_analysis_coverage = {}
    page = request.query_params.get("page", "assets")
    if page not in ("assets", "analysis", "imports", "web", "reports"):
        page = "assets"
    assets = db.query(Asset).order_by(Asset.name, Asset.id).all()
    all_assets = list(assets)
    audits_by_asset = {asset.id: [] for asset in assets}
    for audit in db.query(AuditRun).order_by(
        AuditRun.asset_id, AuditRun.created_at.desc(), AuditRun.id.desc()
    ):
        if audit.asset_id in audits_by_asset:
            audits_by_asset[audit.asset_id].append(audit)
    inventory_statuses = {
        asset.id: inventory_status(audits_by_asset[asset.id]) for asset in assets
    }
    asset_query = request.query_params.get('q', '').strip()
    inventory_filter = request.query_params.get('inventory', 'all')
    if inventory_filter not in ('all', 'ready', 'stale', 'missing', 'failed'):
        inventory_filter = 'all'
    if page == 'assets':
        needle = asset_query.casefold()
        if needle:
            assets = [
                asset for asset in assets
                if needle in asset.name.casefold() or needle in asset.ip_address.casefold()
            ]
        if inventory_filter == 'ready':
            assets = [
                asset for asset in assets
                if inventory_statuses[asset.id]['state'] == 'current'
            ]
        elif inventory_filter == 'stale':
            assets = [
                asset for asset in assets
                if inventory_statuses[asset.id]['state'] == 'stale'
            ]
        elif inventory_filter == 'missing':
            assets = [asset for asset in assets if not inventory_statuses[asset.id]['latest_inventory']]
        elif inventory_filter == 'failed':
            assets = [
                asset for asset in assets
                if inventory_statuses[asset.id]['latest_attempt']
                and inventory_statuses[asset.id]['latest_attempt'].status == 'failed'
            ]
    batch_ids = []
    for value in request.query_params.get('asset_ids', '').split(','):
        try:
            asset_id = int(value)
        except ValueError:
            continue
        if asset_id in inventory_statuses and asset_id not in batch_ids:
            batch_ids.append(asset_id)
    assets_by_id = {asset.id: asset for asset in all_assets}
    batch_results = [
        (
            assets_by_id[asset_id],
            inventory_statuses[asset_id]['latest_attempt'],
            audit_payload(inventory_statuses[asset_id]['latest_attempt']).get('error')
            if inventory_statuses[asset_id]['latest_attempt']
            and inventory_statuses[asset_id]['latest_attempt'].status == 'failed'
            else None,
        )
        for asset_id in batch_ids
    ]
    return tpl.TemplateResponse(
        request,
        "dashboard_v2.html",
        {
            "assets": assets,
            "asset_count": len(assets),
            "asset_query": asset_query,
            "inventory_filter": inventory_filter,
            "inventory_statuses": inventory_statuses,
            "findings": findings,
            "queue_details": queue_details,
            "web_observations": db.query(WebObservation)
            .order_by(WebObservation.observed_at.desc())
            .all(),
            "summary": summary,
            "top_findings": [f for f in findings if f.status != "not_affected"][:5],
            "page": page,
            "remediations": {x.cve_id: x for x in db.query(Remediation)},
            "done": request.query_params.get('done'),
            "batch_success": request.query_params.get('success', '0'),
            "batch_failed": request.query_params.get('failed', '0'),
            "batch_results": batch_results,
            "notice": request.query_params.get('notice'),
            "import_message": request.query_params.get('import_message'),
            "import_error": request.query_params.get('import_error'),
            "latest_analysis": latest_analysis,
            "latest_analysis_coverage": latest_analysis_coverage,
        },
    )


@app.get('/assets/new')
def asset_new(request: Request):
    return tpl.TemplateResponse(
        request,
        'asset_form.html',
        {'page': 'assets', 'form_error': request.query_params.get('error')},
    )


@app.post('/assets/new')
def asset_create(
    name: str = Form(...),
    address: str = Form(...),
    purpose: str = Form(''),
    os_type: str = Form('unknown'),
    criticality: int = Form(3),
    exposure: str = Form('unknown'),
    connection_type: str = Form('web'),
    username: str = Form(''),
    password: str = Form(''),
    ssh_host_fingerprint: str = Form(''),
    db: Session = Depends(get_db),
):
    if (
        not name.strip()
        or not address.strip()
        or not 1 <= criticality <= 5
        or exposure not in ('internal', 'external', 'unknown')
        or connection_type not in ('ssh', 'wmi', 'rdp', 'web')
    ):
        return RedirectResponse('/assets/new?error=Проверьте+поля+актива', 303)
    if db.query(Asset).filter_by(ip_address=address.strip()).first():
        return RedirectResponse(
            '/assets/new?error=Актив+с+таким+адресом+уже+существует', 303
        )
    fingerprint = clean_ssh_fingerprint(ssh_host_fingerprint)
    if fingerprint and (not fingerprint.startswith('SHA256:') or len(fingerprint) > 64):
        return RedirectResponse(
            '/assets/new?error=Укажите+SSH-отпечаток+в+формате+SHA256', 303
        )
    a = Asset(
        name=name.strip(),
        ip_address=address.strip(),
        purpose=purpose.strip(),
        os_type=os_type,
        criticality=criticality,
        exposure=exposure,
    )
    db.add(a)
    db.flush()
    db.add(
        AssetConnection(
            asset_id=a.id,
            connection_type=connection_type,
            username=username.strip() or None,
            ssh_host_fingerprint=fingerprint,
        )
    )
    if password and connection_type != 'web':
        db.add(AssetSecret(asset_id=a.id, ciphertext=encrypt(password)))
    db.commit()
    return RedirectResponse(f'/assets/{a.id}', 303)


@app.get('/assets/{asset_id}')
def asset_detail(asset_id: int, request: Request, db: Session = Depends(get_db)):
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(404, 'Актив не найден')
    audits = (
        db.query(AuditRun)
        .filter_by(asset_id=asset_id)
        .order_by(AuditRun.created_at.desc(), AuditRun.id.desc())
        .all()
    )
    systems = {a.id: present(a.details) for a in audits}
    audit_details = {}
    for audit in audits:
        try:
            audit_details[audit.id] = json.loads(audit.details)
        except (TypeError, ValueError):
            audit_details[audit.id] = {}
    errors = {}
    for audit in audits:
        if audit.status == 'failed':
            try:
                errors[audit.id] = json.loads(audit.details).get(
                    'error', 'Ошибка аудита'
                )
            except (TypeError, ValueError, AttributeError):
                errors[audit.id] = 'Ошибка аудита'
    latest = next(
        (
            (a, systems[a.id])
            for a in audits
            if a.status == 'success' and systems[a.id] and any(systems[a.id].values())
        ),
        None,
    )
    current_inventory = inventory_status(audits)
    latest_snapshots = {}
    seen_methods = set()
    for audit in audits:
        if (
            audit.status != 'success'
            or audit.method not in ('ssh', 'wmi', 'verified-import')
            or audit.method in seen_methods
        ):
            continue
        try:
            data = json.loads(audit.details)
        except (TypeError, ValueError):
            continue
        if data.get('inventory_snapshot') is True:
            seen_methods.add(audit.method)
            latest_snapshots[audit.method] = (
                {
                    x.software_id
                    for x in db.query(AuditSoftware).filter_by(audit_id=audit.id)
                },
                audit.created_at,
            )
    stale_software = {
        s.id
        for s in asset.software
        if (
            s.source in latest_snapshots
            and s.id not in latest_snapshots[s.source][0]
            and s.observed_at <= latest_snapshots[s.source][1]
        )
    }
    asset_findings, queue_details = ordered(db, asset_id, include_negative=True)
    finding_id = request.query_params.get('finding', '')
    return_to_analysis = request.query_params.get('from') == 'analysis'
    if not finding_id.isdigit():
        finding_id = ''
    return tpl.TemplateResponse(
        request,
        'asset_detail.html',
        {
            'page': 'assets',
            'asset': asset,
            'connection': db.get(AssetConnection, asset_id),
            'connection_issue': connection_issue(db.get(AssetConnection, asset_id)),
            'findings': asset_findings,
            'queue_details': queue_details,
            'observations': db.query(WebObservation)
            .filter_by(asset_id=asset_id)
            .order_by(WebObservation.observed_at.desc())
            .all(),
            'audits': audits,
            'systems': systems,
            'audit_details': audit_details,
            'errors': errors,
            'latest_system': latest,
            'inventory_status': current_inventory,
            'stale_software': stale_software,
            'remediations': {x.cve_id: x for x in db.query(Remediation)},
            'notice': request.query_params.get('notice'),
            'return_to_analysis': return_to_analysis,
            'return_finding_id': finding_id,
        },
    )


@app.post('/assets/{asset_id}/delete')
def delete_asset(asset_id: int, db: Session = Depends(get_db)):
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(404, 'Актив не найден')
    audit_ids = [a.id for a in db.query(AuditRun).filter_by(asset_id=asset_id)]
    if audit_ids:
        db.query(AuditSoftware).filter(AuditSoftware.audit_id.in_(audit_ids)).delete(
            synchronize_session=False
        )
    for model in (
        Finding,
        WebObservation,
        AuditRun,
        AssetSecret,
        AssetConnection,
        Software,
    ):
        db.query(model).filter_by(asset_id=asset_id).delete(synchronize_session=False)
    for event in db.query(AuditEvent).all():
        try:
            details = json.loads(event.details)
        except (TypeError, ValueError):
            continue
        if (
            details.get('asset_id') == asset_id
            or details.get('ip_address') == asset.ip_address
        ):
            db.delete(event)
    db.delete(asset)
    db.commit()
    return RedirectResponse('/', 303)


@app.post('/cve/{cve_id}/remediation')
def remediation_update(
    cve_id: str,
    asset_id: int = Form(...),
    guidance: str = Form(...),
    source: str = Form(''),
    db: Session = Depends(get_db),
):
    if not db.get(Vulnerability, cve_id) or not db.get(Asset, asset_id):
        raise HTTPException(404, 'Запись не найдена')
    if not guidance.strip():
        raise HTTPException(400, 'Укажите способ устранения')
    db.merge(
        Remediation(
            cve_id=cve_id, guidance=guidance.strip(), source=source.strip() or None
        )
    )
    db.commit()
    return RedirectResponse(f'/assets/{asset_id}', 303)


@app.post('/assets/{asset_id}/exposure')
def update_exposure(
    asset_id: int, exposure: str = Form(...), db: Session = Depends(get_db)
):
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(404, 'Актив не найден')
    if exposure not in ('internal', 'external', 'unknown'):
        raise HTTPException(400, 'Неизвестный тип доступности')
    asset.exposure = exposure
    analyze(db, asset_id)
    return RedirectResponse(f'/assets/{asset_id}', 303)


@app.post('/assets/{asset_id}/criticality')
def update_criticality(
    asset_id: int, criticality: int = Form(...), db: Session = Depends(get_db)
):
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(404, 'Актив не найден')
    if not 1 <= criticality <= 5:
        raise HTTPException(400, 'Критичность должна быть от 1 до 5')
    asset.criticality = criticality
    db.commit()
    return RedirectResponse(f'/assets/{asset_id}', 303)


@app.post('/assets/{asset_id}/credentials')
def update_credentials(
    asset_id: int,
    connection_type: str = Form(...),
    username: str = Form(''),
    password: str = Form(''),
    ssh_host_fingerprint: str = Form(''),
    db: Session = Depends(get_db),
):
    if not db.get(Asset, asset_id):
        raise HTTPException(404, 'Актив не найден')
    if connection_type not in ('web', 'ssh', 'wmi', 'rdp'):
        raise HTTPException(400, 'Неизвестный тип подключения')
    previous = db.get(AssetConnection, asset_id)
    new_username = username.strip() or None
    changed = previous is not None and (
        previous.connection_type != connection_type or previous.username != new_username
    )
    if changed or connection_type == 'web':
        secret = db.get(AssetSecret, asset_id)
        if secret:
            db.delete(secret)
            db.flush()
    fingerprint = clean_ssh_fingerprint(ssh_host_fingerprint)
    if fingerprint and (not fingerprint.startswith('SHA256:') or len(fingerprint) > 64):
        raise HTTPException(400, 'Укажите SSH-отпечаток в формате SHA256:...')
    db.merge(
        AssetConnection(
            asset_id=asset_id,
            connection_type=connection_type,
            username=new_username,
            ssh_host_fingerprint=fingerprint,
        )
    )
    if password and connection_type != 'web':
        db.merge(AssetSecret(asset_id=asset_id, ciphertext=encrypt(password)))
    db.commit()
    return RedirectResponse(f'/assets/{asset_id}', 303)


@app.post('/assets/{asset_id}/analyze')
def asset_analyze(
    asset_id: int, password: str = Form(''), db: Session = Depends(get_db)
):
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(404, 'Актив не найден')
    conn = db.get(AssetConnection, asset_id)
    issue = connection_issue(conn)
    if issue:
        return RedirectResponse(f'/assets/{asset_id}?notice=connection_required', 303)
    result = None
    observed = []
    try:
        if conn.connection_type == 'web':
            url = (
                asset.ip_address
                if asset.ip_address.startswith(('http://', 'https://'))
                else 'http://' + asset.ip_address
            )
            result = check(url)
            db.add(
                WebObservation(
                    asset_id=asset.id,
                    url=url,
                    status_code=result['status_code'],
                    content_type=result['content_type'],
                    bytes_observed=result['bytes_observed'],
                    page_title=result.get('title'),
                    security_headers=json.dumps(result['security_headers']),
                )
            )
        elif conn.connection_type in ('ssh', 'wmi'):
            secret = db.get(AssetSecret, asset_id)
            credential = password or (decrypt(secret.ciphertext) if secret else '')
            result = (
                collect_ssh(
                    asset.ip_address,
                    conn.username,
                    credential,
                    asset.os_type,
                    conn.ssh_host_fingerprint,
                )
                if conn.connection_type == 'ssh'
                else collect_wmi(asset.ip_address, conn.username, credential)
            )
            if (
                conn.connection_type == 'ssh'
                and not conn.ssh_host_fingerprint
                and result.get('ssh_host_fingerprint')
            ):
                conn.ssh_host_fingerprint = result['ssh_host_fingerprint']
            detected = os_family(present(result))
            if detected:
                asset.os_type = detected
            platform = (result.get('system') or {}).get('PLATFORM')
            if isinstance(platform, str) and platform.strip():
                asset.platform = platform.strip().lower()
            for package in result.get('packages', []):
                name = (package.get('name') or '').strip()
                version = (package.get('version') or '').strip() or None
                vendor = (
                    package.get('vendor') or 'unknown'
                ).strip().lower() or 'unknown'
                if not name:
                    continue
                name = name.lower()
                existing = (
                    db.query(Software)
                    .filter_by(
                        asset_id=asset.id,
                        vendor=vendor,
                        product=name,
                        version=version,
                        source=conn.connection_type,
                    )
                    .first()
                )
                if not existing:
                    existing = Software(
                        asset_id=asset.id,
                        vendor=vendor,
                        product=name,
                        version=version,
                        source=conn.connection_type,
                        confidence='observed',
                    )
                    db.add(existing)
                    db.flush()
                else:
                    existing.observed_at = datetime.utcnow()
                observed.append(existing)
        elif conn.connection_type == 'rdp':
            result = check_port(asset.ip_address, 3389)
            result['note'] = (
                result.get('note', '') + ' RDP проверяет только доступность порта'
            ).strip()
        else:
            raise ValueError('Неизвестный тип подключения')
        if conn.connection_type in ('ssh', 'wmi'):
            result['inventory_snapshot'] = result.get('inventory_complete') is True
        audit = AuditRun(
            asset_id=asset.id,
            method=conn.connection_type,
            status='success',
            details=json.dumps(result, ensure_ascii=False),
        )
        db.add(audit)
        db.flush()
        for software in {x.id: x for x in observed}.values():
            db.add(AuditSoftware(audit_id=audit.id, software_id=software.id))
    except Exception as e:
        db.rollback()
        result = None
        db.add(
            AuditRun(
                asset_id=asset.id,
                method=conn.connection_type,
                status='failed',
                details=json.dumps({'error': str(e)}, ensure_ascii=False),
            )
        )
    db.commit()
    if conn.connection_type in ('ssh', 'wmi') and result and 'packages' in result:
        analyze(db, asset.id)
    return RedirectResponse(f'/assets/{asset.id}', 303)


@app.post('/assets/batch-audit')
def batch_audit(asset_ids: list[int] = Form([]), db: Session = Depends(get_db)):
    ids = list(dict.fromkeys(asset_ids))
    if not ids:
        return RedirectResponse('/?notice=batch_selection_required', 303)
    if len(ids) > 50:
        raise HTTPException(400, 'Выберите не более 50 активов')
    if db.query(Asset).filter(Asset.id.in_(ids)).count() != len(ids):
        raise HTTPException(400, 'Некоторые активы не найдены')
    success = 0
    failed = 0
    for asset_id in ids:
        connection = db.get(AssetConnection, asset_id)
        issue = connection_issue(connection)
        if issue:
            db.add(
                AuditRun(
                    asset_id=asset_id,
                    method='unknown',
                    status='failed',
                    details=json.dumps(
                        {'error': issue},
                        ensure_ascii=False,
                    ),
                )
            )
            db.commit()
            failed += 1
            continue
        try:
            asset_analyze(asset_id, password='', db=db)
            last = (
                db.query(AuditRun)
                .filter_by(asset_id=asset_id)
                .order_by(AuditRun.id.desc())
                .first()
            )
            if last and last.status == 'success':
                success += 1
            else:
                failed += 1
        except Exception:
            db.rollback()
            db.add(
                AuditRun(
                    asset_id=asset_id,
                    method='unknown',
                    status='failed',
                    details=json.dumps(
                        {'error': 'Аудит или анализ завершился ошибкой'},
                        ensure_ascii=False,
                    ),
                )
            )
            db.commit()
            failed += 1
    selected = ','.join(str(asset_id) for asset_id in ids)
    return RedirectResponse(
        f'/?done=batch&success={success}&failed={failed}&asset_ids={selected}', 303
    )


@app.get('/assets/{asset_id}/export.json')
def asset_export(asset_id: int, db: Session = Depends(get_db)):
    a = db.get(Asset, asset_id)
    if not a:
        raise HTTPException(404, 'Актив не найден')
    c = db.get(AssetConnection, asset_id)
    software = list(a.software)
    snapshots = {}
    snapshot_times = {}
    for method in ('ssh', 'wmi', 'verified-import'):
        runs = (
            db.query(AuditRun)
            .filter_by(asset_id=a.id, method=method, status='success')
            .order_by(AuditRun.created_at.desc(), AuditRun.id.desc())
            .all()
        )
        latest = None
        for run in runs:
            try:
                valid = json.loads(run.details).get('inventory_snapshot') is True
            except (ValueError, TypeError, AttributeError):
                valid = False
            if valid:
                latest = run
                break
        if latest:
            current = {
                x.software_id
                for x in db.query(AuditSoftware).filter_by(audit_id=latest.id)
            }
            snapshots[method] = [
                i for i, s in enumerate(software) if s.id in current
            ]
            snapshot_times[method] = latest.created_at.isoformat()
    payload = {
        'format': 'asset-monitor-v2',
        'assets': [
            {
                'name': a.name,
                'ip_address': a.ip_address,
                'purpose': a.purpose,
                'os_type': a.os_type,
                'criticality': a.criticality,
                'exposure': a.exposure,
                'platform': a.platform,
                'connection_type': c.connection_type if c else 'web',
                'username': c.username if c else None,
                'ssh_host_fingerprint': c.ssh_host_fingerprint if c else None,
                'software': [
                    {
                        'vendor': s.vendor,
                        'product': s.product,
                        'version': s.version,
                        'source': s.source,
                        'observed_at': s.observed_at.isoformat(),
                    }
                    for s in software
                ],
                'inventory_snapshots': snapshots,
                'inventory_snapshot_times': snapshot_times,
            }
        ],
    }
    return Response(
        json.dumps(payload, ensure_ascii=False, indent=2),
        media_type='application/json',
        headers={'Content-Disposition': f'attachment; filename=asset-{asset_id}.json'},
    )


@app.get('/report/{report_type}')
def printable_report(
    report_type: str,
    request: Request,
    asset_id: int | None = None,
    db: Session = Depends(get_db),
):
    if report_type not in ('all', 'asset', 'critical'):
        raise HTTPException(404, 'Отчёт не найден')
    assets = (
        db.query(Asset).filter(Asset.id == asset_id).all()
        if report_type == 'asset'
        else db.query(Asset).all()
    )
    if report_type == 'asset' and not assets:
        raise HTTPException(404, 'Актив не найден')
    findings, queue_details = ordered(db, include_negative=True)
    report_audits = (
        db.query(AuditRun)
        .filter(AuditRun.asset_id.in_([asset.id for asset in assets]))
        .order_by(AuditRun.asset_id, AuditRun.created_at.desc(), AuditRun.id.desc())
        .all()
        if assets
        else []
    )
    audits_by_asset = {asset.id: [] for asset in assets}
    for audit in report_audits:
        audits_by_asset[audit.asset_id].append(audit)
    inventory_statuses = {
        asset.id: inventory_status(audits_by_asset[asset.id]) for asset in assets
    }
    audits = (
        report_audits
        if report_type == 'asset'
        else []
    )
    audit_data = {}
    latest_snapshots = {}
    for audit in audits:
        try:
            audit_data[audit.id] = json.loads(audit.details)
            audit_data[audit.id]['display_system'] = present(audit.details)
        except (TypeError, ValueError):
            audit_data[audit.id] = {}
        if (
            audit.status == 'success'
            and audit.method in ('ssh', 'wmi', 'verified-import')
            and audit.method not in latest_snapshots
            and audit_data[audit.id].get('inventory_snapshot') is True
        ):
            latest_snapshots[audit.method] = (
                {
                    x.software_id
                    for x in db.query(AuditSoftware).filter_by(audit_id=audit.id)
                },
                audit.created_at,
            )
    stale_software = {
        s.id
        for asset in assets
        for s in asset.software
        if (
            s.source in latest_snapshots
            and s.id not in latest_snapshots[s.source][0]
            and s.observed_at <= latest_snapshots[s.source][1]
        )
    }
    return tpl.TemplateResponse(
        request,
        'print_report.html',
        {
            'page': 'reports',
            'kind': report_type,
            'assets': assets,
            'findings': findings,
            'queue_details': queue_details,
            'audits': audits,
            'audit_data': audit_data,
            'stale_software': stale_software,
            'inventory_statuses': inventory_statuses,
            'generated_at': datetime.utcnow(),
            'report_summary': {
                'assets': len(assets),
                'software': sum(len(asset.software) for asset in assets),
                'findings': sum(f.asset_id in {asset.id for asset in assets} for f in findings),
                'latest_analysis': db.query(AuditEvent)
                .filter_by(event_type='analysis_run')
                .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
                .first(),
            },
            'remediations': {x.cve_id: x for x in db.query(Remediation)},
        },
    )


@app.post("/assets")
def add_asset(
    name: str = Form(...),
    ip_address: str = Form(...),
    os_type: str = Form("unknown"),
    purpose: str = Form("unspecified"),
    criticality: int = Form(3),
    exposure: str = Form("unknown"),
    db: Session = Depends(get_db),
):
    try:
        ipaddress.ip_address(ip_address)
    except ValueError:
        raise HTTPException(400, "IP address is invalid")
    if (
        not name.strip()
        or not 1 <= criticality <= 5
        or exposure not in ("internal", "external", "unknown")
    ):
        raise HTTPException(400, "Asset fields are invalid")
    asset = db.query(Asset).filter_by(ip_address=ip_address).one_or_none()
    if asset is None:
        asset = Asset(
            name=name.strip(),
            ip_address=ip_address,
            os_type=os_type,
            purpose=purpose,
            criticality=criticality,
            exposure=exposure,
        )
        db.add(asset)
    else:
        asset.name = name.strip()
        asset.os_type = os_type
        asset.purpose = purpose
        asset.criticality = criticality
        asset.exposure = exposure
    record(db, "asset_manual_upsert", ip_address=ip_address)
    db.commit()
    return RedirectResponse("/", 303)


@app.post("/software")
def add_software(
    asset_id: int = Form(...),
    vendor: str = Form(...),
    product: str = Form(...),
    version: str = Form(""),
    source: str = Form("manual"),
    db: Session = Depends(get_db),
):
    if (
        not db.get(Asset, asset_id)
        or not vendor.strip()
        or not product.strip()
        or not source.strip()
    ):
        raise HTTPException(400, "Software fields are invalid")
    vendor, product, version, source = (
        vendor.strip().lower(),
        product.strip().lower(),
        version.strip() or None,
        source.strip(),
    )
    software = (
        db.query(Software)
        .filter_by(
            asset_id=asset_id,
            vendor=vendor,
            product=product,
            version=version,
            source=source,
        )
        .one_or_none()
    )
    if software:
        software.observed_at = datetime.utcnow()
    else:
        db.add(
            Software(
                asset_id=asset_id,
                vendor=vendor,
                product=product,
                version=version,
                source=source,
            )
        )
    record(
        db, "software_manual_upsert", asset_id=asset_id, vendor=vendor, product=product
    )
    db.commit()
    return RedirectResponse("/", 303)


@app.post("/catalog")
def add_cve(
    cve_id: str = Form(...),
    vendor: str = Form(...),
    product: str = Form(...),
    version_start: str = Form(""),
    version_end: str = Form(""),
    cvss: float = Form(...),
    epss: float = Form(0),
    impact: str = Form("C"),
    description: str = Form(...),
    db: Session = Depends(get_db),
):
    db.merge(
        Vulnerability(
            cve_id=cve_id.upper(),
            vendor=vendor.lower(),
            product=product.lower(),
            version_start=version_start or None,
            version_end=version_end or None,
            cvss=cvss,
            epss=epss,
            impact=impact,
            description=description,
            snapshot="local-manual",
        )
    )
    evidence = db.get(Evidence, cve_id.upper()) or Evidence(cve_id=cve_id.upper())
    evidence.cvss_known = True
    db.add(evidence)
    db.commit()
    return RedirectResponse("/", 303)


@app.post("/analyze")
def run(db: Session = Depends(get_db)):
    analyze(db)
    return RedirectResponse("/?page=analysis&done=1", 303)


async def upload_json(file: UploadFile):
    if not file.filename.lower().endswith(".json"):
        raise HTTPException(400, "Only JSON files are accepted")
    raw = await file.read(5_000_001)
    if len(raw) > 5_000_000:
        raise HTTPException(413, "Maximum upload size is 5 MB")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(400, "Invalid UTF-8 JSON")


@app.post("/imports/inventory")
async def import_inventory(file: UploadFile = File(...), db: Session = Depends(get_db)):
    try:
        summary = load_payload(await upload_json(file), db, commit=False, return_summary=True)
        analyze(db)
    except (HTTPException, TypeError, ValueError) as e:
        db.rollback()
        return RedirectResponse(f'/?page=imports&import_error={quote_plus(str(e.detail if isinstance(e, HTTPException) else e))}', 303)
    message = (
        'Инвентарь: новых активов — {assets_created}, обновлено активов — '
        '{assets_updated}; новых наблюдений ПО — {software_created}, обновлено — '
        '{software_updated}. Результаты анализа пересчитаны.'
    ).format(**summary)
    return RedirectResponse(
        f'/?page=imports&import_message={quote_plus(message)}', 303
    )


@app.post("/imports/evidence")
async def import_evidence(file: UploadFile = File(...), db: Session = Depends(get_db)):
    try:
        summary = import_snapshot(await upload_json(file), db, return_summary=True)
        analyze(db)
    except (HTTPException, ValueError, TypeError) as e:
        db.rollback()
        return RedirectResponse(f'/?page=imports&import_error={quote_plus(str(e.detail if isinstance(e, HTTPException) else e))}', 303)
    message = (
        'Снимок KEV/EPSS: значений KEV — {kev_values}, EPSS — {epss_values}. '
        'Результаты анализа пересчитаны.'
    ).format(**summary)
    return RedirectResponse(
        f'/?page=imports&import_message={quote_plus(message)}', 303
    )


@app.post("/imports/nvd")
async def import_nvd(file: UploadFile = File(...), db: Session = Depends(get_db)):
    try:
        summary = import_payload(await upload_json(file), db, commit=False, return_summary=True)
        analyze(db)
    except (HTTPException, KeyError, TypeError, ValueError) as e:
        db.rollback()
        message = e.detail if isinstance(e, HTTPException) else f'Некорректный NVD JSON: {e}'
        return RedirectResponse(f'/?page=imports&import_error={quote_plus(str(message))}', 303)
    message = (
        'NVD: новых CVE — {cves_created}, обновлено CVE — {cves_updated}, '
        'правил CPE — {cpe_rules}. Результаты анализа пересчитаны.'
    ).format(**summary)
    return RedirectResponse(
        f'/?page=imports&import_message={quote_plus(message)}', 303
    )


@app.post("/imports/supplier-assessments")
async def import_supplier_assessment_file(
    file: UploadFile = File(...), db: Session = Depends(get_db)
):
    try:
        summary = import_supplier_assessments(
            await upload_json(file), db, return_summary=True
        )
        if isinstance(summary, int):
            summary = {'created': summary, 'updated': 0}
        analyze(db)
        record(
            db,
            'supplier_assessment_import',
            assessments=summary['created'] + summary['updated'],
            **summary,
        )
        db.commit()
    except (HTTPException, TypeError, ValueError) as e:
        db.rollback()
        return RedirectResponse(f'/?page=imports&import_error={quote_plus(str(e.detail if isinstance(e, HTTPException) else e))}', 303)
    message = (
        'Выводы поставщика: создано — {created}, обновлено — {updated}. '
        'Результаты анализа пересчитаны.'
    ).format(**summary)
    return RedirectResponse(
        f'/?page=imports&import_message={quote_plus(message)}', 303
    )


@app.post("/web-check")
def web_check(
    asset_id: int = Form(...), url: str = Form(...), db: Session = Depends(get_db)
):
    try:
        result = check(url)
    except (PermissionError, ValueError) as e:
        raise HTTPException(400, str(e))
    db.add(
        WebObservation(
            asset_id=asset_id,
            url=url,
            status_code=result["status_code"],
            content_type=result["content_type"],
            bytes_observed=result["bytes_observed"],
            page_title=result.get("title"),
            security_headers=json.dumps(result["security_headers"]),
        )
    )
    record(
        db, "web_check", asset_id=asset_id, url=url, status_code=result["status_code"]
    )
    db.commit()
    return RedirectResponse("/", 303)


@app.get("/reports/findings.csv")
def report(db: Session = Depends(get_db)):
    o = io.StringIO()
    w = SafeCsvWriter(csv.writer(o))
    w.writerow(
        [
            "asset",
            "software",
            "cve",
            "status",
            "kev",
            "kev_date",
            "kev_source",
            "exposure",
            "criticality",
            "cvss",
            "cvss_version",
            "epss",
            "epss_date",
            "epss_source",
            "epss_comparable",
            "rationale",
            "missing_data",
            "decision_source",
            "decision_url",
            "conditions",
            "source",
            "remediation",
            "action",
        ]
    )
    findings, details = ordered(db, include_negative=True)
    for f in findings:
        d = details[f.id]
        w.writerow(
            [
                f.asset.name,
                f"{f.software.vendor}:{f.software.product}:{f.software.version or '?'}",
                f.cve_id,
                f.status,
                d['kev'],
                d['kev_date'],
                d['kev_source'],
                d['exposure'],
                d['criticality'],
                d['cvss'],
                d['cvss_version'],
                d['epss'],
                d['epss_date'],
                d['epss_source'],
                d['epss_comparable'],
                f.rationale,
                f.missing_data,
                f.decision_source,
                f.decision_url,
                f.vulnerability.conditions,
                (
                    db.get(Remediation, f.cve_id).source
                    if db.get(Remediation, f.cve_id)
                    else None
                ),
                (
                    db.get(Remediation, f.cve_id).guidance
                    if db.get(Remediation, f.cve_id)
                    else None
                ),
                d['action'],
            ]
        )
    return Response(
        o.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=findings.csv"},
    )


@app.get("/reports/web-observations.csv")
def web_report(db: Session = Depends(get_db)):
    o = io.StringIO()
    w = SafeCsvWriter(csv.writer(o))
    w.writerow(
        [
            "asset",
            "url",
            "status_code",
            "content_type",
            "bytes_observed",
            "title",
            "security_headers",
            "observed_at",
        ]
    )
    for x in db.query(WebObservation).order_by(WebObservation.observed_at.desc()):
        w.writerow(
            [
                x.asset.name,
                x.url,
                x.status_code,
                x.content_type,
                x.bytes_observed,
                x.page_title,
                x.security_headers,
                x.observed_at,
            ]
        )
    return Response(
        o.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=web-observations.csv"},
    )


@app.get("/reports/analysis.json")
def analysis_report(db: Session = Depends(get_db)):
    records = []
    findings, details = ordered(db, include_negative=True)
    for f in findings:
        d = details[f.id]
        records.append(
            {
                "asset": {
                    "id": f.asset.id,
                    "name": f.asset.name,
                    "ip_address": f.asset.ip_address,
                    "purpose": f.asset.purpose,
                    "criticality": f.asset.criticality,
                    "exposure": f.asset.exposure,
                    "platform": f.asset.platform,
                },
                "software": {
                    "vendor": f.software.vendor,
                    "product": f.software.product,
                    "version": f.software.version,
                    "source": f.software.source,
                    "observed_at": f.software.observed_at.isoformat(),
                },
                "cve": {
                    "id": f.cve_id,
                    "cvss": d["cvss"],
                    "cvss_version": d["cvss_version"],
                    "epss": d["epss"],
                    "epss_date": d["epss_date"],
                    "epss_source": d["epss_source"],
                    "epss_comparable": d["epss_comparable"],
                    "kev": d["kev"],
                    "kev_date": d["kev_date"],
                    "kev_source": d["kev_source"],
                    "snapshot": f.vulnerability.snapshot,
                    "conditions": f.vulnerability.conditions,
                    "source": (
                        db.get(Remediation, f.cve_id).source
                        if db.get(Remediation, f.cve_id)
                        else None
                    ),
                    "remediation": (
                        db.get(Remediation, f.cve_id).guidance
                        if db.get(Remediation, f.cve_id)
                        else None
                    ),
                },
                "applicability": f.status,
                "action": d["action"],
                "threat": f.threat,
                "rationale": f.rationale,
                "missing_data": f.missing_data,
                "decision_source": f.decision_source,
                "decision_url": f.decision_url,
                "analyzed_at": f.analyzed_at.isoformat(),
            }
        )
    return Response(
        json.dumps(
            {"report_format": "asset-monitor-analysis-v2", "records": records},
            ensure_ascii=False,
            indent=2,
        ),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=analysis-report.json"},
    )


@app.get("/reports/audit.csv")
def audit_report(db: Session = Depends(get_db)):
    o = io.StringIO()
    w = SafeCsvWriter(csv.writer(o))
    w.writerow(["event_type", "details", "created_at"])
    for event in db.query(AuditEvent).order_by(
        AuditEvent.created_at.desc(), AuditEvent.id.desc()
    ):
        w.writerow([event.event_type, event.details, event.created_at])
    return Response(
        o.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=audit.csv"},
    )


@app.get('/reports/vulnerability-catalog.json')
def catalog_export(db: Session = Depends(get_db)):
    records = []
    for v in db.query(Vulnerability).order_by(Vulnerability.cve_id):
        remediation = db.get(Remediation, v.cve_id)
        evidence = db.get(Evidence, v.cve_id)
        rules = []
        for r in db.query(CpeRule).filter_by(cve_id=v.cve_id):
            b = db.get(CpeBounds, r.id)
            rules.append(
                {
                    'criteria': r.criteria,
                    'operator': r.node_operator,
                    'version_start': r.version_start,
                    'start_exclusive': b.start_exclusive if b else None,
                    'version_end': r.version_end,
                    'end_inclusive': r.end_inclusive,
                    'exact_version': b.exact_version if b else None,
                }
            )
        configuration = db.get(CveConfiguration, v.cve_id)
        records.append(
            {
                'cve': v.cve_id,
                'vendor': v.vendor,
                'product': v.product,
                'version_start': v.version_start,
                'version_end': v.version_end,
                'end_inclusive': v.end_inclusive,
                'cvss': cvss_value(v, evidence),
                'cvss_version': evidence.cvss_version if evidence else None,
                'description': v.description,
                'snapshot': v.snapshot,
                'recommendation': remediation.guidance if remediation else None,
                'source': remediation.source if remediation else None,
                'cpe_rules': rules,
                'nvd_configurations': (
                    json.loads(configuration.raw_json) if configuration else None
                ),
            }
        )
    return Response(
        json.dumps(
            {'format': 'asset-monitor-catalog-export-v1', 'vulnerabilities': records},
            ensure_ascii=False,
            indent=2,
        ),
        media_type='application/json',
        headers={
            'Content-Disposition': 'attachment; filename=vulnerability-catalog.json'
        },
    )
