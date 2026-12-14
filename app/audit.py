import json
from .models import AuditEvent


def record(db, event_type, **details):
    db.add(
        AuditEvent(
            event_type=event_type,
            details=json.dumps(details, ensure_ascii=False, sort_keys=True),
        )
    )
