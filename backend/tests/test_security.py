import pytest
from app.services.security import normalize_and_validate_indicator
from fastapi import HTTPException
from fastapi import Request
from app.api.deps import _rate_limit_store, rate_limiter

def test_valid_urls_normalization():
    norm, host, itype = normalize_and_validate_indicator("https://Example.COM/Path/Login.php?ref=123#fragment")
    assert norm == "https://example.com/Path/Login.php?ref=123"
    assert host == "example.com"
    assert itype == "URL"

def test_valid_domain_normalization():
    norm, host, itype = normalize_and_validate_indicator("malicious-subdomain.badsite.org")
    assert norm == "http://malicious-subdomain.badsite.org/"
    assert host == "malicious-subdomain.badsite.org"
    assert itype == "DOMAIN"

def test_ssrf_blocks_localhost():
    with pytest.raises(HTTPException) as exc_info:
        normalize_and_validate_indicator("http://localhost/admin")
    assert exc_info.value.status_code == 400
    assert "disallowed" in exc_info.value.detail.lower()

def test_ssrf_blocks_loopback_ip():
    with pytest.raises(HTTPException) as exc_info:
        normalize_and_validate_indicator("http://127.0.0.1:8080/secret")
    assert exc_info.value.status_code == 400
    assert "private/loopback" in exc_info.value.detail.lower()

def test_ssrf_blocks_private_class_a():
    with pytest.raises(HTTPException) as exc_info:
        normalize_and_validate_indicator("http://10.0.0.15/internal")
    assert exc_info.value.status_code == 400

def test_ssrf_blocks_cloud_metadata():
    with pytest.raises(HTTPException) as exc_info:
        normalize_and_validate_indicator("http://169.254.169.254/latest/meta-data/")
    assert exc_info.value.status_code == 400

def test_disallowed_schemes():
    for scheme in ["file:///etc/passwd", "ftp://evil.com/payload", "javascript:alert(1)"]:
        with pytest.raises(HTTPException) as exc_info:
            normalize_and_validate_indicator(scheme)
        assert exc_info.value.status_code == 400

@pytest.mark.parametrize("indicator", [
    "http://127.1/admin", "http://2130706433/", "http://0177.0.0.1/",
    "http://0x7f000001/", "http://[::ffff:127.0.0.1]/",
    "http://metadata.google.internal/", "http://service.localhost/",
    "http://user:password@example.com/", "http://example.com:99999/",
    "http://example.com:/", "http://[not-an-ipv6]/",
])
def test_ssrf_and_malformed_authority_bypass_attempts(indicator):
    with pytest.raises(HTTPException):
        normalize_and_validate_indicator(indicator)

def test_public_domain_with_port_is_accepted():
    normalized, hostname, kind = normalize_and_validate_indicator("example.com:8443/login")
    assert normalized == "http://example.com:8443/login"
    assert hostname == "example.com"
    assert kind == "URL"

def test_invalid_unicode_and_oversized_indicator_are_rejected():
    for value in ["https://\ud800/path", "a" * 513, "https://example.com/\nheader"]:
        with pytest.raises(HTTPException):
            normalize_and_validate_indicator(value)

@pytest.mark.anyio
async def test_rate_limiter_rejects_excess_requests(anyio_backend):
    _rate_limit_store.clear()
    limiter = rate_limiter(requests_per_minute=2)
    request = Request({"type": "http", "method": "GET", "path": "/", "headers": [],
                       "client": ("192.0.2.100", 4000)})
    await limiter(request)
    await limiter(request)
    with pytest.raises(HTTPException) as exc_info:
        await limiter(request)
    assert exc_info.value.status_code == 429
    _rate_limit_store.clear()
