import httpx
import pytest

from app.discovery.crtsh_client import SourceError
from app.discovery.shodan_client import fetch_shodan_dns


def make_client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def no_sleep(_):
    pass


def test_missing_key_raises(monkeypatch):
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    with pytest.raises(SourceError, match="absente"):
        fetch_shodan_dns("example.com")


def test_pagination_collects_all_pages():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        page = int(request.url.params["page"])
        return httpx.Response(200, json={"data": [{"p": page}], "more": page < 2})

    records = fetch_shodan_dns("example.com", api_key="k", client=make_client(handler), sleep=no_sleep)
    assert records == [{"p": 1}, {"p": 2}]
    assert calls["n"] == 2


def test_invalid_key_is_not_retried():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        return httpx.Response(401)

    with pytest.raises(SourceError, match="invalide"):
        fetch_shodan_dns("example.com", api_key="k", client=make_client(handler), sleep=no_sleep)
    assert calls["n"] == 1


def test_insufficient_plan_raises():
    client = make_client(lambda request: httpx.Response(402))
    with pytest.raises(SourceError, match="plan"):
        fetch_shodan_dns("example.com", api_key="k", client=client, sleep=no_sleep)


def test_retry_then_success():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] < 3:
            return httpx.Response(503)
        return httpx.Response(200, json={"data": [], "more": False})

    fetch_shodan_dns("example.com", api_key="k", client=make_client(handler), sleep=no_sleep)
    assert calls["n"] == 3


def test_unknown_domain_returns_empty_list():
    client = make_client(lambda request: httpx.Response(404))
    assert fetch_shodan_dns("example.com", api_key="k", client=client, sleep=no_sleep) == []