"""Low-impact HTTP inventory check for explicitly authorized web origins."""

import argparse, json, os, time
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

MAX_BYTES = 131072


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Title(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_title = False
        self.value = ""

    def handle_starttag(self, tag, attrs):
        self.in_title = tag.lower() == "title"

    def handle_endtag(self, tag):
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.value += data


def origin(url):
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.netloc:
        raise ValueError("Only absolute HTTP(S) URLs are allowed")
    return f"{p.scheme}://{p.netloc}".lower()


def validate(url):
    if os.getenv("ASSET_MONITOR_ALLOW_HTTP_CHECK") != "1":
        raise PermissionError(
            "Set ASSET_MONITOR_ALLOW_HTTP_CHECK=1 after target authorization"
        )
    allowed = {
        x.strip().rstrip("/").lower()
        for x in os.getenv("ASSET_MONITOR_ALLOWED_ORIGINS", "").split(",")
        if x.strip()
    }
    if origin(url) not in allowed:
        raise PermissionError("Target origin is not in ASSET_MONITOR_ALLOWED_ORIGINS")


def check(url, method="GET"):
    validate(url)
    if method not in ("GET", "HEAD"):
        raise ValueError("Only GET and HEAD are allowed")
    req = Request(
        url,
        method=method,
        headers={
            "User-Agent": "AssetMonitor-Coursework/2.0",
            "Accept": "text/html,application/xhtml+xml",
        },
    )
    start = time.monotonic()
    try:
        with build_opener(NoRedirect).open(req, timeout=8) as response:
            body = response.read(MAX_BYTES) if method == "GET" else b""
            headers = dict(response.headers)
            status = response.status
    except HTTPError as e:
        body = e.read(MAX_BYTES)
        headers = dict(e.headers)
        status = e.code
    except (URLError, OSError, TimeoutError) as e:
        raise ValueError('Не удалось подключиться к веб-адресу или истекло время ожидания') from e
    headers = {name.lower(): value for name, value in headers.items()}
    report = {
        "url": url,
        "method": method,
        "status_code": status,
        "content_type": headers.get("content-type", ""),
        "bytes_observed": len(body),
        "security_headers": {
            h: h in headers
            for h in (
                "content-security-policy",
                "strict-transport-security",
                "x-content-type-options",
                "x-frame-options",
                "referrer-policy",
            )
        },
    }
    report['response_time_seconds'] = round(time.monotonic() - start, 3)
    report['server'] = headers.get('server')
    report['powered_by'] = headers.get('x-powered-by')
    if method == "GET" and "html" in report["content_type"].lower():
        parser = Title()
        parser.feed(body.decode("utf-8", "replace"))
        report["title"] = parser.value.strip()[:200]
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("url")
    p.add_argument("--method", choices=("GET", "HEAD"), default="GET")
    p.add_argument("--acknowledge-authorization", action="store_true")
    a = p.parse_args()
    if not a.acknowledge_authorization:
        p.error("Explicit acknowledgement is required")
    print(json.dumps(check(a.url, a.method), ensure_ascii=False, indent=2))
