from types import SimpleNamespace

import pytest
from fast_flights import FlightQuery, create_query

from flights_mcp import scraper as scraper_mod
from flights_mcp.scraper import FlightScraper, ScrapeBlocked, ScrapeError

QUERY = create_query(flights=[FlightQuery(date="2026-12-30", from_airport="FRA", to_airport="LIS")])


def make(responses, monkeypatch):
    monkeypatch.setattr(scraper_mod, "RETRY_BASE_DELAY", 0)
    monkeypatch.setattr(scraper_mod.random, "random", lambda: 0)
    s = FlightScraper(consent_cookie="SOCS=x", cache_ttl=0)
    calls = iter(responses)

    def new_client():
        item = next(calls)

        def get(url, params):
            if isinstance(item, Exception):
                raise item
            return item

        return SimpleNamespace(get=get)

    monkeypatch.setattr(s, "_new_client", new_client)
    return s


def resp(url="https://www.google.com/travel/flights?tfs=x", text="<script class=\"ds:1\">", status=200):
    return SimpleNamespace(url=url, text=text, status_code=status)


def test_retries_verification_interstitial(monkeypatch):
    s = make([resp(url="https://www.google.com/sgsync?url=x", text="Verifying..."), resp()], monkeypatch)
    assert "ds:1" in s._fetch_html(QUERY)


def test_retries_network_error(monkeypatch):
    s = make([OSError("boom"), resp()], monkeypatch)
    assert "ds:1" in s._fetch_html(QUERY)


def test_gives_up_after_max_attempts(monkeypatch):
    bad = resp(url="https://www.google.com/sgsync?url=x", text="Verifying...")
    s = make([bad, bad, bad], monkeypatch)
    with pytest.raises(ScrapeBlocked, match="verification page"):
        s._fetch_html(QUERY)


def test_consent_redirect_is_not_retried(monkeypatch):
    s = make([resp(url="https://consent.google.com/m?continue=x", text="Bevor Sie fortfahren")], monkeypatch)
    with pytest.raises(ScrapeBlocked, match="CONSENT_COOKIE"):
        s._fetch_html(QUERY)


def test_captcha_and_http_errors(monkeypatch):
    s = make([resp(url="https://www.google.com/sorry/index?x")], monkeypatch)
    with pytest.raises(ScrapeBlocked, match="SCRAPE_PROXY"):
        s._fetch_html(QUERY)
    s = make([resp(status=500)], monkeypatch)
    with pytest.raises(ScrapeError, match="HTTP 500"):
        s._fetch_html(QUERY)


def result_page(data: str) -> str:
    return f"<script class=\"ds:1\">AF_initDataCallback({{key: 'ds:1', hash: '2', data:{data}}});</script>"


@pytest.mark.parametrize("data", ["[], sideChannel: {}", "[null,null,null,null,1], sideChannel: {}"])
def test_empty_answer_means_no_flights(monkeypatch, data):
    s = make([resp(text=result_page(data))], monkeypatch)
    assert s._fetch_sync(QUERY) == []


def test_google_error_is_not_reported_as_no_flights(monkeypatch):
    s = make([resp(text=result_page("null,errorHasStatus: true,"))], monkeypatch)
    with pytest.raises(ScrapeError, match="answered with an error"):
        s._fetch_sync(QUERY)


def test_unknown_layout_is_reported(monkeypatch):
    s = make([resp(text=result_page("[1,2], sideChannel: {}")), resp(text="<script class=\"ds:1\">data:{oops,</script>")], monkeypatch)
    for _ in range(2):
        with pytest.raises(ScrapeError, match="unexpected format"):
            s._fetch_sync(QUERY)
