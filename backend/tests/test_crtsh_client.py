import httpx
import pytest

from app.discovery.crtsh_client import SourceError, fetch_crtsh


def make_client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def no_sleep(_seconds):
    pass


def test_success_returns_records():
    def handler(request):
        assert request.url.params["q"] == "%.example.com"
        return httpx.Response(200, json=[{"id": 1}])

    result = fetch_crtsh("example.com", client=make_client(handler), sleep=no_sleep)
    assert result == [{"id": 1}]


def test_empty_body_means_no_certificates():
    client = make_client(lambda request: httpx.Response(200, text=""))
    assert fetch_crtsh("example.com", client=client, sleep=no_sleep) == []


def test_retries_then_succeeds():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] < 3:
            return httpx.Response(503)
        return httpx.Response(200, json=[])

    fetch_crtsh("example.com", client=make_client(handler), sleep=no_sleep)
    assert calls["n"] == 3


def test_gives_up_after_max_retries():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        return httpx.Response(503)

    with pytest.raises(SourceError):
        fetch_crtsh("example.com", client=make_client(handler), sleep=no_sleep)
    assert calls["n"] == 3


def test_timeout_is_retried_then_fails():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        raise httpx.ConnectTimeout("timeout simulé")

    with pytest.raises(SourceError):
        fetch_crtsh("example.com", client=make_client(handler), sleep=no_sleep)
    assert calls["n"] == 3


def test_client_error_is_not_retried():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        return httpx.Response(404)

    with pytest.raises(SourceError):
        fetch_crtsh("example.com", client=make_client(handler), sleep=no_sleep)
    assert calls["n"] == 1


def test_invalid_json_raises():
    client = make_client(lambda request: httpx.Response(200, text="pas du json"))
    with pytest.raises(SourceError):
        fetch_crtsh("example.com", client=client, sleep=no_sleep)