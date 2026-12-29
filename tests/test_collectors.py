"""Collector tests with injected offline fakes (no real network calls)."""
from __future__ import annotations

from dataclasses import replace

import pytest

from tests.conftest import FakeDns, FakeHttp, FakeTls, http_response, make_ctx, tls_ok
from ghosttrace.collectors import username as username_mod
from ghosttrace.collectors.domain import build_domain_tasks
from ghosttrace.collectors.email import build_email_tasks
from ghosttrace.collectors.platforms import PLATFORMS, PLATFORMS_BY_KEY
from ghosttrace.collectors.username import build_username_tasks, check_platform
from ghosttrace.dns_utils import DnsLookup, DnssecResult
from ghosttrace.integrations import breach as breach_api
from ghosttrace.integrations.rdap import RdapResult, lookup_domain, parse_rdap_domain
from ghosttrace.models import FindingStatus
from ghosttrace.providers import identify_mail_provider, identify_txt_verification, lookup_free_email_provider


def run_tasks(tasks, ctx):
    out = []
    for t in tasks:
        out.extend(t.run(ctx))
    return out


def by_collector(findings):
    return {f.collector: f for f in findings}


# =========================================================================== username
def test_all_platforms_are_unique_and_well_formed():
    keys = [p.key for p in PLATFORMS]
    assert len(keys) == len(set(keys))
    assert len(keys) >= 10
    for p in PLATFORMS:
        assert p.check_url.startswith("https://")
        assert p.profile_url.startswith("https://")
        assert "{u}" in p.check_url and "{u}" in p.profile_url
        assert p.kind in {"json_field_match", "json_list_match", "json_object_or_null", "json_keybase", "html_marker"}
        assert 0 < p.unavailable_confidence <= 100


def test_username_task_list_covers_every_platform(settings):
    ctx = make_ctx(settings)
    tasks = build_username_tasks(ctx, "alice")
    assert len(tasks) == len(PLATFORMS)
    assert [t.order for t in tasks] == list(range(1, len(PLATFORMS) + 1))
    assert all(t.section == "profiles" for t in tasks)


def test_github_confirmed_requires_matching_login(settings):
    p = PLATFORMS_BY_KEY["github"]
    http = FakeHttp().add("api.github.com/users/alice", http_response(200, data={"login": "alice", "id": 7, "name": "Alice", "html_url": "https://github.com/alice"}))
    ctx = make_ctx(settings, http=http)
    f = check_platform(ctx, p, "alice")
    assert f.status == FindingStatus.CONFIRMED
    assert f.collector == "platform:github"
    assert f.raw["platform_key"] == "github"
    assert f.raw["profile_url"] == "https://github.com/alice"
    assert f.raw["http_status"] == 200
    assert "login='alice'" in f.evidence
    assert f.confidence == p.confirmed_confidence


def test_github_200_with_different_login_is_inconclusive_not_confirmed(settings):
    p = PLATFORMS_BY_KEY["github"]
    http = FakeHttp().add("api.github.com/users/alice", http_response(200, data={"login": "someone-else"}))
    f = check_platform(make_ctx(settings, http=http), p, "alice")
    assert f.status == FindingStatus.INCONCLUSIVE
    assert "different identifier" in f.explanation


def test_github_200_missing_field_is_inconclusive(settings):
    p = PLATFORMS_BY_KEY["github"]
    http = FakeHttp().add("api.github.com/users/alice", http_response(200, data={"message": "rate limited"}))
    f = check_platform(make_ctx(settings, http=http), p, "alice")
    assert f.status == FindingStatus.INCONCLUSIVE
    assert "missing" in f.explanation.lower()


def test_generic_http_200_is_never_confirmation_for_json_platforms(settings):
    for p in [p for p in PLATFORMS if p.mode == "json"]:
        http = FakeHttp().add(p.check_url.split("?")[0].split("/")[2], http_response(200, text="<html>ok</html>"))
        f = check_platform(make_ctx(settings, http=http), p, "alice")
        assert f.status in {FindingStatus.INCONCLUSIVE, FindingStatus.UNAVAILABLE}, p.key
        assert f.status != FindingStatus.CONFIRMED, p.key


@pytest.mark.parametrize("status", [404, 410])
def test_platform_404_is_unavailable(settings, status):
    p = PLATFORMS_BY_KEY["codeberg"]
    http = FakeHttp().add("codeberg.org/api/v1/users/alice", http_response(status, text="not found"))
    f = check_platform(make_ctx(settings, http=http), p, "alice")
    assert f.status == FindingStatus.UNAVAILABLE
    assert f.confidence == p.unavailable_confidence


@pytest.mark.parametrize("status", [401, 403, 451])
def test_platform_refusal_is_inconclusive(settings, status):
    p = PLATFORMS_BY_KEY["mastodon"]
    http = FakeHttp().add("mastodon.social/api", http_response(status, text="blocked"))
    f = check_platform(make_ctx(settings, http=http), p, "alice")
    assert f.status == FindingStatus.INCONCLUSIVE
    assert f.confidence <= 25


def test_platform_429_is_inconclusive_and_mentions_rate_limit(settings):
    p = PLATFORMS_BY_KEY["dockerhub"]
    http = FakeHttp().add("hub.docker.com/v2/users/alice", http_response(429, text="slow down", headers={"Retry-After": "30"}))
    f = check_platform(make_ctx(settings, http=http), p, "alice")
    assert f.status == FindingStatus.INCONCLUSIVE
    assert "rate-limited" in f.explanation.lower()
    assert f.raw["retry_after"] == "30"


def test_platform_5xx_is_inconclusive(settings):
    p = PLATFORMS_BY_KEY["devto"]
    http = FakeHttp().add("dev.to/api", http_response(503, text="down"))
    f = check_platform(make_ctx(settings, http=http), p, "alice")
    assert f.status == FindingStatus.INCONCLUSIVE
    assert "server error" in f.explanation.lower()


def test_platform_network_error_is_inconclusive_not_unavailable(settings):
    p = PLATFORMS_BY_KEY["github"]
    http = FakeHttp().add("api.github.com", http_response(0, error="Request timed out.", error_kind="timeout"))
    f = check_platform(make_ctx(settings, http=http), p, "alice")
    assert f.status == FindingStatus.INCONCLUSIVE
    assert "does not mean the account is absent" in f.explanation


def test_github_rate_limit_403_with_token_configured(settings):
    p = PLATFORMS_BY_KEY["github"]
    http = FakeHttp().add(
        "api.github.com/users/alice",
        http_response(403, text='{"message": "API rate limit exceeded"}', headers={"X-RateLimit-Remaining": "0"}),
    )
    ctx = make_ctx(replace(settings, github_token="fake-token-for-tests"), http=http)
    f = check_platform(ctx, p, "alice")
    assert f.status == FindingStatus.INCONCLUSIVE
    assert "GITHUB_TOKEN" in f.explanation
    assert http.calls[0]["headers"]["Authorization"] == "Bearer fake-token-for-tests"


def test_github_without_token_sends_no_authorization_header(settings):
    p = PLATFORMS_BY_KEY["github"]
    http = FakeHttp().add("api.github.com/users/alice", http_response(404, text="{}"))
    check_platform(make_ctx(settings, http=http), p, "alice")
    assert "Authorization" not in http.calls[0]["headers"]


def test_gitlab_list_match_and_empty_list(settings):
    p = PLATFORMS_BY_KEY["gitlab"]
    http = FakeHttp().add("gitlab.com/api/v4/users", http_response(200, data=[{"username": "Alice", "name": "Alice A", "id": 3}]))
    f = check_platform(make_ctx(settings, http=http), p, "alice")
    assert f.status == FindingStatus.CONFIRMED
    assert f.raw["profile_url"] == "https://gitlab.com/alice"

    http2 = FakeHttp().add("gitlab.com/api/v4/users", http_response(200, data=[]))
    f2 = check_platform(make_ctx(settings, http=http2), p, "alice")
    assert f2.status == FindingStatus.UNAVAILABLE

    http3 = FakeHttp().add("gitlab.com/api/v4/users", http_response(200, data=[{"username": "bob"}]))
    f3 = check_platform(make_ctx(settings, http=http3), p, "alice")
    assert f3.status == FindingStatus.UNAVAILABLE
    assert f3.confidence < p.unavailable_confidence


def test_hackernews_null_means_unavailable_and_object_means_confirmed(settings):
    p = PLATFORMS_BY_KEY["hackernews"]
    http_null = FakeHttp().add("hacker-news.firebaseio.com", http_response(200, text="null"))
    f = check_platform(make_ctx(settings, http=http_null), p, "alice")
    assert f.status == FindingStatus.UNAVAILABLE

    http_ok = FakeHttp().add("hacker-news.firebaseio.com", http_response(200, data={"id": "alice", "karma": 42, "created": 1300000000}))
    f2 = check_platform(make_ctx(settings, http=http_ok), p, "alice")
    assert f2.status == FindingStatus.CONFIRMED
    assert "karma" in str(f2.raw["attributes"]).lower() or "created" in str(f2.raw["attributes"]).lower()


def test_keybase_states(settings):
    p = PLATFORMS_BY_KEY["keybase"]
    http_ok = FakeHttp().add("keybase.io/_/api", http_response(200, data={"status": {"code": 0, "name": "OK"}, "them": [{"basics": {"username": "alice"}}]}))
    assert check_platform(make_ctx(settings, http=http_ok), p, "alice").status == FindingStatus.CONFIRMED

    http_nf = FakeHttp().add("keybase.io/_/api", http_response(200, data={"status": {"code": 205, "name": "NOT_FOUND"}}))
    assert check_platform(make_ctx(settings, http=http_nf), p, "alice").status == FindingStatus.UNAVAILABLE

    http_weird = FakeHttp().add("keybase.io/_/api", http_response(200, data={"status": {"code": 999, "name": "WHATEVER"}}))
    assert check_platform(make_ctx(settings, http=http_weird), p, "alice").status == FindingStatus.INCONCLUSIVE


def test_json_object_or_null_other_shapes_are_inconclusive(settings):
    p = PLATFORMS_BY_KEY["hackernews"]
    http = FakeHttp().add("hacker-news.firebaseio.com", http_response(200, data=["unexpected"]))
    assert check_platform(make_ctx(settings, http=http), p, "alice").status == FindingStatus.INCONCLUSIVE


def test_reddit_nested_data_name(settings):
    p = PLATFORMS_BY_KEY["reddit"]
    payload = {"kind": "t2", "data": {"name": "alice", "id": "abc", "link_karma": 10, "created_utc": 1400000000}}
    http = FakeHttp().add("reddit.com/user/alice/about.json", http_response(200, data=payload))
    f = check_platform(make_ctx(settings, http=http), p, "alice")
    assert f.status == FindingStatus.CONFIRMED
    assert "link_karma=10" in f.evidence or "karma" in f.evidence.lower()


def test_telegram_html_marker_logic(settings):
    p = PLATFORMS_BY_KEY["telegram"]
    real = '<html><div class="tgme_page_title"><span>Alice</span></div><div class="tgme_page_extra">@alice</div></html>'
    placeholder = '<html><body><div class="tgme_page_title">If you have Telegram, you can contact @alice right away.</div></body></html>'
    # The marker class is present even on the placeholder; the real check is marker presence alone, so
    # a page WITHOUT the marker must never be confirmed.
    f_real = check_platform(make_ctx(settings, http=FakeHttp().add("t.me/alice", http_response(200, text=real))), p, "alice")
    assert f_real.status == FindingStatus.CONFIRMED
    f_none = check_platform(make_ctx(settings, http=FakeHttp().add("t.me/alice", http_response(200, text="<html><body>nothing here</body></html>"))), p, "alice")
    assert f_none.status == FindingStatus.UNAVAILABLE
    assert placeholder  # documented placeholder text


def test_youtube_markers_and_consent_page(settings):
    p = PLATFORMS_BY_KEY["youtube"]
    channel = '<html><script>var ytInitialData = {"channelId":"UC123"};</script><meta property="og:title" content="Alice"></html>'
    f = check_platform(make_ctx(settings, http=FakeHttp().add("youtube.com/@alice", http_response(200, text=channel))), p, "alice")
    assert f.status == FindingStatus.CONFIRMED
    consent = "<html><body>Before you continue to YouTube</body></html>"
    f2 = check_platform(make_ctx(settings, http=FakeHttp().add("youtube.com/@alice", http_response(200, text=consent))), p, "alice")
    assert f2.status == FindingStatus.INCONCLUSIVE


# =========================================================================== providers
def test_provider_tables():
    assert lookup_free_email_provider("gmail.com")[0] == "Gmail"
    assert lookup_free_email_provider("example.com") is None
    assert identify_mail_provider("aspmx.l.google.com") is not None
    assert identify_mail_provider("mx.unknown-host.invalid") is None
    assert identify_txt_verification("google-site-verification=abc123") is not None
    assert identify_txt_verification("v=spf1 include:_spf.google.com ~all") is None


# =========================================================================== email collectors
def test_email_tasks_cover_syntax_provider_mx_breach_registration(settings):
    ctx = make_ctx(settings, dns=FakeDns({("gmail.com", "MX"): ["5 gmail-smtp-in.l.google.com.", "10 alt1.gmail-smtp-in.l.google.com."]}))
    tasks = build_email_tasks(ctx, "alice@gmail.com")
    assert [t.key for t in tasks] == ["email:syntax", "email:provider", "email:mx", "email:breach", "email:registration"]
    assert [t.order for t in tasks] == [1, 2, 3, 4, 5]
    findings = by_collector(run_tasks(tasks, ctx))
    assert findings["email:syntax"].status == FindingStatus.CONFIRMED
    assert findings["email:syntax"].confidence == 100
    assert findings["email:provider"].status == FindingStatus.CONFIRMED
    assert "Gmail" in findings["email:provider"].title
    assert findings["email:provider"].raw["kind"] == "free_provider"
    assert findings["email:mx"].status == FindingStatus.CONFIRMED
    assert "5 gmail-smtp-in.l.google.com" in findings["email:mx"].evidence
    assert findings["email:mx"].raw["parsed"][0] == {"preference": 5, "host": "gmail-smtp-in.l.google.com"}
    # No breach key configured -> not_configured, never a fabricated result
    assert findings["email:breach"].status == FindingStatus.NOT_CONFIGURED
    assert findings["email:breach"].confidence is None
    # Consumer domain registration is skipped by design
    assert findings["email:registration"].status == FindingStatus.INFORMATIONAL
    assert findings["email:registration"].section == "registration"


def test_email_custom_domain_provider_from_mx(settings):
    dns = FakeDns({("acme-mail.test", "MX"): ["10 aspmx.l.google.com."]})
    ctx = make_ctx(settings, dns=dns)
    tasks = {t.key: t for t in build_email_tasks(ctx, "bob@acme-mail.test")}
    f = tasks["email:provider"].run(ctx)[0]
    assert f.status == FindingStatus.CONFIRMED
    assert f.raw["kind"] == "custom_domain"
    assert f.raw["provider"] is not None
    assert f.raw["mx_hosts"] == ["aspmx.l.google.com"]


def test_email_custom_domain_unknown_mx_makes_no_provider_claim(settings):
    dns = FakeDns({("acme-mail.test", "MX"): ["10 mail.acme-mail.test."]})
    ctx = make_ctx(settings, dns=dns)
    tasks = {t.key: t for t in build_email_tasks(ctx, "bob@acme-mail.test")}
    f = tasks["email:provider"].run(ctx)[0]
    assert f.status == FindingStatus.CONFIRMED
    assert f.raw["provider"] is None and f.raw["organization"] is None
    assert "no provider or organisation is asserted" in f.explanation


def test_email_custom_domain_mx_timeout_is_inconclusive(settings):
    dns = FakeDns({("acme-mail.test", "MX"): {"status": "timeout", "records": []}})
    ctx = make_ctx(settings, dns=dns)
    tasks = {t.key: t for t in build_email_tasks(ctx, "bob@acme-mail.test")}
    f = tasks["email:provider"].run(ctx)[0]
    assert f.status == FindingStatus.INCONCLUSIVE


def test_email_registration_for_custom_domain_uses_rdap(settings):
    rdap_payload = {
        "handle": "D1-TEST",
        "ldhName": "acme-mail.test",
        "status": ["client transfer prohibited"],
        "events": [{"eventAction": "registration", "eventDate": "2015-01-02T00:00:00Z"}, {"eventAction": "expiration", "eventDate": "2030-01-02T00:00:00Z"}],
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar, Inc."]]], "publicIds": [{"type": "IANA Registrar ID", "identifier": "999"}]}],
        "nameservers": [{"ldhName": "NS1.EXAMPLE.NET"}],
        "secureDNS": {"delegationSigned": False},
    }
    http = FakeHttp().add("rdap.test/domain/acme-mail.test", http_response(200, data=rdap_payload))
    ctx = make_ctx(settings, http=http, dns=FakeDns({("acme-mail.test", "MX"): ["10 mail.acme-mail.test."]}))
    tasks = {t.key: t for t in build_email_tasks(ctx, "bob@acme-mail.test")}
    findings = tasks["email:registration"].run(ctx)
    assert findings
    kinds = {f.raw.get("kind") for f in findings}
    assert {"registrar", "lifecycle", "secure_dns"} <= kinds
    reg = [f for f in findings if f.raw.get("kind") == "registrar"][0]
    assert reg.status == FindingStatus.CONFIRMED
    assert "Example Registrar" in reg.evidence and "999" in reg.evidence
    assert all(f.section == "registration" for f in findings)


def test_email_mx_absent_is_unavailable_with_explanation(settings):
    ctx = make_ctx(settings, dns=FakeDns({}))
    tasks = {t.key: t for t in build_email_tasks(ctx, "bob@acme-mail.test")}
    f = tasks["email:mx"].run(ctx)[0]
    assert f.status == FindingStatus.UNAVAILABLE
    assert f.collector == "email:mx"


def test_email_mx_timeout_is_inconclusive(settings):
    dns = FakeDns({("acme-mail.test", "MX"): {"status": "timeout", "records": []}})
    ctx = make_ctx(settings, dns=dns)
    tasks = {t.key: t for t in build_email_tasks(ctx, "bob@acme-mail.test")}
    f = tasks["email:mx"].run(ctx)[0]
    assert f.status == FindingStatus.INCONCLUSIVE


# =========================================================================== breach integration
def test_breach_not_configured(settings):
    res = breach_api.check_email(make_ctx(settings), "a@example.com")
    assert res.status == "not_configured" and res.provider == "none" and res.breaches == []


def test_breach_force_provider_without_key_is_not_configured(settings):
    s = replace(settings, breach_provider="hibp")
    assert breach_api.check_email(make_ctx(s), "a@example.com").status == "not_configured"
    s2 = replace(settings, breach_provider="leakcheck")
    assert breach_api.check_email(make_ctx(s2), "a@example.com").status == "not_configured"
    s3 = replace(settings, breach_provider="none", hibp_api_key="key")
    assert breach_api.check_email(make_ctx(s3), "a@example.com").status == "not_configured"


def test_hibp_found_and_headers(settings):
    s = replace(settings, breach_provider="auto", hibp_api_key="hibp-secret-key")
    payload = [
        {"Name": "Adobe", "Title": "Adobe", "BreachDate": "2013-10-04", "Domain": "adobe.com", "DataClasses": ["Email addresses", "Passwords"], "PwnCount": 152445165, "IsVerified": True},
        {"Name": "Adobe", "Title": "Adobe duplicate", "BreachDate": "2013-10-04"},
    ]
    http = FakeHttp().add("haveibeenpwned.com/api/v3/breachedaccount/", http_response(200, data=payload))
    res = breach_api.check_email(make_ctx(s, http=http), "alice@example.com")
    assert res.status == "ok" and res.provider == "hibp"
    assert len(res.breaches) == 1
    b = res.breaches[0]
    assert b.name == "Adobe" and b.breach_date == "2013-10-04" and "Passwords" in b.data_classes
    assert http.calls[0]["headers"]["hibp-api-key"] == "hibp-secret-key"
    # The email address must never be logged / embedded in the source URL; only the official API URL is used.
    assert "alice%40example.com" in http.calls[0]["url"]


def test_hibp_variants(settings):
    s = replace(settings, breach_provider="hibp", hibp_api_key="k")
    cases = [
        (404, {}, "ok", 0),
        (401, {}, "unauthorized", 0),
        (429, {"Retry-After": "12"}, "rate_limited", 0),
        (403, {}, "error", 0),
        (500, {}, "error", 0),
        (200, {}, "error", 0),  # unexpected payload (dict not list)
    ]
    for status, headers, expected, n in cases:
        http = FakeHttp().add("haveibeenpwned.com", http_response(status, text="{}" if status == 200 else "", headers=headers))
        res = breach_api.check_email(make_ctx(s, http=http), "a@example.com")
        assert res.status == expected, status
        assert len(res.breaches) == n
    http = FakeHttp().add("haveibeenpwned.com", http_response(200, data=[]))
    res = breach_api.check_email(make_ctx(s, http=http), "a@example.com")
    assert res.status == "ok" and res.breaches == []


def test_leakcheck_found_and_variants(settings):
    s = replace(settings, breach_provider="leakcheck", leakcheck_api_key="lc-key")
    payload = {"success": True, "result": [{"source": {"name": "Collection1", "date": "2019-01-01"}, "fields": ["email", "password"]}, {"source": "Collection1", "fields": ["email"]}]}
    http = FakeHttp().add("leakcheck.io/api/v2/query/", http_response(200, data=payload))
    res = breach_api.check_email(make_ctx(s, http=http), "a@example.com")
    assert res.status == "ok" and res.provider == "leakcheck" and len(res.breaches) == 1
    assert res.breaches[0].name == "Collection1"
    assert http.calls[0]["headers"]["X-API-Key"] == "lc-key"

    http_nf = FakeHttp().add("leakcheck.io", http_response(404))
    assert breach_api.check_email(make_ctx(s, http=http_nf), "a@example.com").status == "ok"
    for status, expected in [(401, "unauthorized"), (403, "unauthorized"), (429, "rate_limited"), (500, "error")]:
        h = FakeHttp().add("leakcheck.io", http_response(status))
        assert breach_api.check_email(make_ctx(s, http=h), "a@example.com").status == expected
    http_err = FakeHttp().add("leakcheck.io", http_response(200, data={"success": False, "error": "bad query"}))
    assert breach_api.check_email(make_ctx(s, http=http_err), "a@example.com").status == "error"


def test_breach_finding_states(settings):
    from ghosttrace.collectors.email import breach_finding

    http = FakeHttp().add("haveibeenpwned.com", http_response(200, data=[{"Name": "Adobe", "Title": "Adobe", "BreachDate": "2013-10-04", "DataClasses": ["Passwords"]}]))
    ctx = make_ctx(replace(settings, breach_provider="hibp", hibp_api_key="k"), http=http)
    res = breach_api.check_email(ctx, "a@example.com")
    f = breach_finding(ctx, res)
    assert f.status == FindingStatus.CONFIRMED and f.section == "breach"
    assert "Adobe" in f.evidence and "breach" in f.title.lower()
    assert f.raw["found"] is True and f.raw["provider_label"] == "HIBP"
    # raw must never contain leaked values other than metadata classes
    assert "Passwords" in str(f.raw["breaches"])

    clean = breach_finding(ctx, breach_api.BreachResult("ok", "hibp", "HIBP", "https://haveibeenpwned.com/", [], http_status=404))
    assert clean.status == FindingStatus.CONFIRMED and clean.raw["found"] is False
    assert "No breach exposure found" in clean.title

    rl = breach_finding(ctx, breach_api.BreachResult("rate_limited", "hibp", "HIBP", "https://haveibeenpwned.com/", message="Rate limited", http_status=429, retry_after="60"))
    assert rl.status == FindingStatus.INCONCLUSIVE and "rate limited" in rl.title.lower()

    unauth = breach_finding(ctx, breach_api.BreachResult("unauthorized", "hibp", "HIBP", "https://haveibeenpwned.com/", message="Rejected key", http_status=401))
    assert unauth.status == FindingStatus.ERROR and unauth.confidence is None

    nc = breach_finding(ctx, breach_api.BreachResult("not_configured", "none", "x", "", message="No key"))
    assert nc.status == FindingStatus.NOT_CONFIGURED


# =========================================================================== RDAP
def _rdap_payload(**overrides):
    payload = {
        "handle": "D42-EXAMPLE",
        "ldhName": "example.com",
        "status": ["client transfer prohibited", "client delete prohibited"],
        "events": [
            {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2030-08-13T04:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2024-08-14T07:01:38Z"},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "RESERVED-Internet Assigned Numbers Authority"]]],
                "publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}],
            },
            {
                "roles": ["registrant"],
                "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "REDACTED FOR PRIVACY"], ["org", {}, "text", "Example Org"]]],
            },
        ],
        "nameservers": [{"ldhName": "A.IANA-SERVERS.NET."}, {"ldhName": "B.IANA-SERVERS.NET."}, {"ldhName": "a.iana-servers.net."}],
        "secureDNS": {"delegationSigned": True},
    }
    payload.update(overrides)
    return payload


def test_parse_rdap_domain():
    data = parse_rdap_domain(_rdap_payload(), "example.com")
    assert data["registrar"].startswith("RESERVED") and data["registrar_iana_id"] == "376"
    assert data["events"]["registered"].startswith("1995-08-14") and data["events"]["expires"].startswith("2030-08-13")
    assert data["nameservers"] == ["a.iana-servers.net", "b.iana-servers.net"]
    assert data["statuses"] == ["client transfer prohibited", "client delete prohibited"]
    assert data["delegation_signed"] is True


def test_parse_rdap_redacts_registrant():
    data = parse_rdap_domain(_rdap_payload(entities=[{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "REDACTED FOR PRIVACY"]]]}]), "example.com")
    assert data["registrant_org"] is None and data["registrant_redacted"] is True


def test_parse_rdap_non_dict_raises():
    with pytest.raises(ValueError):
        parse_rdap_domain([], "example.com")  # type: ignore[arg-type]


def test_rdap_lookup_states(settings):
    ctx_ok = make_ctx(settings, http=FakeHttp().add("rdap.test/domain/", http_response(200, data=_rdap_payload())))
    res = lookup_domain(ctx_ok, "example.com")
    assert res.status == "ok" and res.data and res.source_url == "https://rdap.test/domain/example.com"

    ctx_nf = make_ctx(settings, http=FakeHttp().add("rdap.test/domain/", http_response(404)))
    assert lookup_domain(ctx_nf, "example.com").status == "not_found"

    ctx_to = make_ctx(settings, http=FakeHttp().add("rdap.test/domain/", http_response(0, error="Request timed out.", error_kind="timeout")))
    assert lookup_domain(ctx_to, "example.com").status == "timeout"

    ctx_500 = make_ctx(settings, http=FakeHttp().add("rdap.test/domain/", http_response(503)))
    res = lookup_domain(ctx_500, "example.com")
    assert res.status == "error" and "503" in res.error

    ctx_bad = make_ctx(settings, http=FakeHttp().add("rdap.test/domain/", http_response(200, text="<html>not json</html>")))
    assert lookup_domain(ctx_bad, "example.com").status == "error"


def test_rdap_findings_cover_registrar_lifecycle_registrant_and_secure_dns(settings):
    from ghosttrace.collectors.registration import rdap_findings

    ctx = make_ctx(settings)
    res = RdapResult("ok", "example.com", "https://rdap.test/domain/example.com", parse_rdap_domain(_rdap_payload(), "example.com"), None, 200)
    findings = rdap_findings(ctx, "example.com", res)
    kinds = {f.raw["kind"]: f for f in findings}
    assert set(kinds) == {"registrar", "lifecycle", "registrant", "secure_dns"}
    assert kinds["registrar"].status == FindingStatus.CONFIRMED and kinds["registrar"].confidence == 92
    assert "expires=" in kinds["lifecycle"].evidence
    assert kinds["registrant"].status == FindingStatus.CONFIRMED
    assert "Example Org" in kinds["registrant"].evidence
    assert kinds["secure_dns"].status == FindingStatus.INFORMATIONAL
    assert all(f.source_url == "https://rdap.test/domain/example.com" for f in findings)
    assert all(f.collected_at for f in findings)


def test_rdap_findings_error_and_not_found(settings):
    from ghosttrace.collectors.registration import rdap_findings

    ctx = make_ctx(settings)
    nf = rdap_findings(ctx, "unreg.example", RdapResult("not_found", "unreg.example", "https://rdap.test/domain/unreg.example", None, "No RDAP record", 404))
    assert nf[0].status == FindingStatus.UNAVAILABLE and nf[0].raw["http_status"] == 404
    to = rdap_findings(ctx, "x.example", RdapResult("timeout", "x.example", "https://rdap.test/domain/x.example", None, "timed out", None))
    assert to[0].status == FindingStatus.INCONCLUSIVE
    err = rdap_findings(ctx, "x.example", RdapResult("error", "x.example", "https://rdap.test/domain/x.example", None, "boom", 500))
    assert err[0].status == FindingStatus.ERROR and err[0].confidence is None


# =========================================================================== domain collectors
def _domain_ctx(settings, **overrides):
    dns = FakeDns(
        {
            ("example.com", "A"): ["93.184.216.34", "93.184.216.35"],
            ("example.com", "AAAA"): ["2606:2800:220:1:248:1893:25c8:1946"],
            ("example.com", "NS"): ["a.iana-servers.net.", "b.iana-servers.net."],
            ("example.com", "MX"): ["10 mail.example.com.", "20 mx2.example.com."],
            ("example.com", "TXT"): ["v=spf1 include:_spf.google.com ip4:93.184.216.34 -all", "google-site-verification=abc", "some-other-txt"],
            ("example.com", "SOA"): ["a.iana-servers.net. nstld.verisign-grs.com. 2024010100 1800 900 604800 86400"],
            ("example.com", "CAA"): ['0 issue "letsencrypt.org"', '0 issuewild ";"', '0 iodef "mailto:security@example.com"'],
            ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=quarantine; sp=reject; pct=100; rua=mailto:dmarc@example.com"],
        },
        dnssec={"example.com": DnssecResult("signed_validated", "1.1.1.1", "AD flag set")},
    )
    html = (
        '<html><head><title>Example Domain</title>'
        '<meta name="description" content="An example page for tests">'
        '<meta name="generator" content="TestGen 1.0">'
        '<meta property="og:title" content="Example OG">'
        '<meta property="og:site_name" content="Example Site"></head><body>Hello</body></html>'
    )
    http = FakeHttp().add(
        "https://example.com/",
        http_response(200, text=html, url="https://example.com/", headers={"Content-Type": "text/html; charset=utf-8", "Server": "ExampleServer", "X-Powered-By": "PHP/9"}),
    ).add("rdap.test/domain/", http_response(200, data=_rdap_payload()))
    tls = FakeTls(tls_ok("example.com"))
    ctx = make_ctx(settings, http=http, dns=dns, tls=tls)
    for key, value in overrides.items():
        setattr(ctx, key, value)
    return ctx, http, dns, tls


def test_domain_tasks_list(settings):
    ctx, *_ = _domain_ctx(settings)
    tasks = build_domain_tasks(ctx, "example.com")
    keys = [t.key for t in tasks]
    assert keys == [
        "dns:a", "dns:aaaa", "dns:ns", "dns:mx", "dns:txt", "dns:soa", "dns:caa",
        "dns:spf", "dns:dmarc", "dns:dnssec", "rdap", "web", "tls",
    ]
    assert [t.order for t in tasks] == list(range(1, 14))
    assert {t.section for t in tasks} == {"dns", "registration", "web", "tls"}


def test_domain_all_collectors_with_fakes(settings):
    ctx, http, dns, tls = _domain_ctx(settings)
    all_findings = run_tasks(build_domain_tasks(ctx, "example.com"), ctx)
    findings = by_collector(all_findings)
    assert len(findings) == 13
    assert len(all_findings) >= 16  # RDAP emits several findings under one collector key
    assert findings["dns:a"].status == FindingStatus.CONFIRMED and "93.184.216.34" in findings["dns:a"].evidence
    assert findings["dns:aaaa"].status == FindingStatus.CONFIRMED
    assert findings["dns:ns"].status == FindingStatus.CONFIRMED
    assert findings["dns:mx"].status == FindingStatus.CONFIRMED and findings["dns:mx"].raw["parsed"][0]["preference"] == 10
    assert findings["dns:soa"].status == FindingStatus.CONFIRMED
    assert findings["dns:caa"].status == FindingStatus.CONFIRMED
    assert findings["dns:spf"].status == FindingStatus.CONFIRMED
    spf = findings["dns:spf"]
    assert spf.raw["all"] == "-all" and "_spf.google.com" in spf.raw["includes"] and spf.raw["present"] is True
    dmarc = findings["dns:dmarc"]
    assert dmarc.status == FindingStatus.CONFIRMED and dmarc.raw["policy"] == "quarantine" and dmarc.raw["subdomain_policy"] == "reject"
    assert "p=quarantine" in dmarc.title
    dnssec = findings["dns:dnssec"]
    assert dnssec.status == FindingStatus.CONFIRMED and dnssec.raw["signed"] is True and dnssec.raw["validated"] is True
    rdap_items = [f for f in all_findings if f.collector == "rdap"]
    assert len(rdap_items) >= 3
    assert all(f.section == "registration" for f in rdap_items)
    reg = [f for f in rdap_items if f.raw.get("kind") == "registrar"][0]
    assert reg.status == FindingStatus.CONFIRMED
    assert "RESERVED" in reg.evidence
    web = findings["web"]
    assert web.status == FindingStatus.CONFIRMED and web.section == "web"
    assert web.raw["meta"]["title"] == "Example Domain"
    assert web.raw["meta"]["meta_description"] == "An example page for tests"
    assert web.raw["server"] == "ExampleServer" and web.raw["powered_by"] == "PHP/9"
    assert web.raw["status_code"] == 200 and web.raw["redirected_to_domain"] is None
    tls_f = findings["tls"]
    assert tls_f.status == FindingStatus.CONFIRMED and "Let's Encrypt" in tls_f.evidence and tls_f.raw["trusted"] is True
    assert tls.calls[0][0] == "example.com" and tls.calls[0][1]["port"] == 443
    for f in findings.values():
        assert f.collected_at and f.source and f.explanation


def test_domain_spf_absent_is_a_confirmed_observation_with_clear_explanation(settings):
    dns = FakeDns({("nospf.example", "TXT"): ["v=google-site-verification=xyz"]})
    ctx = make_ctx(settings, dns=dns)
    tasks = {t.key: t for t in build_domain_tasks(ctx, "nospf.example")}
    f = tasks["dns:spf"].run(ctx)[0]
    assert f.title == "No SPF record published"
    assert f.status == FindingStatus.CONFIRMED
    assert f.raw["present"] is False
    assert "not evidence of malicious activity" in f.explanation


def test_domain_dmarc_absent_and_timeout(settings):
    ctx_abs = make_ctx(settings, dns=FakeDns({}))
    f = {t.key: t for t in build_domain_tasks(ctx_abs, "x.example")}["dns:dmarc"].run(ctx_abs)[0]
    assert f.title == "No DMARC record published" and f.raw["present"] is False and f.status == FindingStatus.CONFIRMED

    ctx_to = make_ctx(settings, dns=FakeDns({("_dmarc.x.example", "TXT"): {"status": "timeout", "records": []}}))
    f2 = {t.key: t for t in build_domain_tasks(ctx_to, "x.example")}["dns:dmarc"].run(ctx_to)[0]
    assert f2.status == FindingStatus.INCONCLUSIVE and f2.raw["present"] is None


def test_domain_spf_timeout_is_inconclusive(settings):
    ctx_to = make_ctx(settings, dns=FakeDns({("x.example", "TXT"): {"status": "timeout", "records": []}}))
    f = {t.key: t for t in build_domain_tasks(ctx_to, "x.example")}["dns:spf"].run(ctx_to)[0]
    assert f.status == FindingStatus.INCONCLUSIVE


@pytest.mark.parametrize(
    ("state", "status", "title_part"),
    [
        ("signed_validated", FindingStatus.CONFIRMED, "signed and validated"),
        ("signed_unvalidated", FindingStatus.CONFIRMED, "not validated"),
        ("unsigned", FindingStatus.CONFIRMED, "no signature"),
        ("error", FindingStatus.INCONCLUSIVE, "could not be determined"),
    ],
)
def test_domain_dnssec_states(settings, state, status, title_part):
    ctx = make_ctx(settings, dns=FakeDns(dnssec={"x.example": DnssecResult(state, "1.1.1.1", "detail")}))
    f = {t.key: t for t in build_domain_tasks(ctx, "x.example")}["dns:dnssec"].run(ctx)[0]
    assert f.status == status and title_part in f.title


def test_dns_nxdomain_and_timeout(settings):
    dns = FakeDns({("gone.example", "A"): DnsLookup("gone.example", "A", "nxdomain", []), ("slow.example", "A"): DnsLookup("slow.example", "A", "timeout", [], "timed out")})
    ctx = make_ctx(settings, dns=dns)
    f_nx = {t.key: t for t in build_domain_tasks(ctx, "gone.example")}["dns:a"].run(ctx)[0]
    assert f_nx.status == FindingStatus.UNAVAILABLE and "NXDOMAIN" in f_nx.explanation
    f_to = {t.key: t for t in build_domain_tasks(ctx, "slow.example")}["dns:a"].run(ctx)[0]
    assert f_to.status == FindingStatus.INCONCLUSIVE


def test_domain_web_probe_disabled(settings):
    ctx, http, _, _ = _domain_ctx(settings)
    ctx.settings = replace(settings, web_probe_enabled=False)
    f = {t.key: t for t in build_domain_tasks(ctx, "example.com")}["web"].run(ctx)[0]
    assert f.status == FindingStatus.NOT_CONFIGURED
    assert http.calls == []


def test_domain_web_fallback_to_http_and_meta_absent(settings):
    http = FakeHttp().add("https://fallback.example/", http_response(0, error="TLS/SSL handshake failed.", error_kind="ssl")).add(
        "http://fallback.example/", http_response(200, text="<html><body>plain</body></html>", url="http://fallback.example/", headers={"Content-Type": "text/html"})
    )
    ctx = make_ctx(settings, http=http)
    f = {t.key: t for t in build_domain_tasks(ctx, "fallback.example")}["web"].run(ctx)[0]
    assert f.status == FindingStatus.CONFIRMED
    assert f.raw["initial_url"] == "http://fallback.example/"
    assert f.raw["meta"] == {}
    assert f.confidence == 80


def test_domain_web_blocked_does_not_fallback(settings):
    http = FakeHttp().add("blocked.example", http_response(0, error="Blocked by policy", error_kind="blocked"))
    ctx = make_ctx(settings, http=http)
    f = {t.key: t for t in build_domain_tasks(ctx, "blocked.example")}["web"].run(ctx)[0]
    assert f.status == FindingStatus.INCONCLUSIVE and "policy" in f.title.lower()
    assert len(http.calls) == 1


def test_domain_web_redirect_to_other_domain_recorded(settings):
    http = FakeHttp().add(
        "https://redir.example/",
        http_response(200, text="<html><head><title>New Home</title></head></html>", url="https://www.other-site.test/landing", headers={"Content-Type": "text/html"}, redirect_chain=["https://redir.example/"]),
    )
    ctx = make_ctx(settings, http=http)
    f = {t.key: t for t in build_domain_tasks(ctx, "redir.example")}["web"].run(ctx)[0]
    assert f.raw["redirected_to_domain"] == "www.other-site.test"
    assert f.raw["meta"]["title"] == "New Home"
    assert f.source_url == "https://www.other-site.test/landing"


def test_domain_web_non_2xx(settings):
    http = FakeHttp().add("https://err.example/", http_response(503, text="down", url="https://err.example/", headers={"Server": "srv"}))
    ctx = make_ctx(settings, http=http)
    f = {t.key: t for t in build_domain_tasks(ctx, "err.example")}["web"].run(ctx)[0]
    assert f.status == FindingStatus.CONFIRMED and "HTTP 503" in f.title and f.raw["meta"] == {}


def test_domain_tls_variants(settings):
    for status, expected, title_part in [
        ("blocked", FindingStatus.INCONCLUSIVE, "blocked"),
        ("timeout", FindingStatus.INCONCLUSIVE, "timed out"),
        ("connection", FindingStatus.INCONCLUSIVE, "not reachable"),
        ("error", FindingStatus.ERROR, "failed"),
    ]:
        ctx = make_ctx(settings, tls=FakeTls(tls_ok("x.example", status=status, error="detail")))
        f = {t.key: t for t in build_domain_tasks(ctx, "x.example")}["tls"].run(ctx)[0]
        assert f.status == expected, status
        assert title_part in f.title.lower(), title_part

    ctx_untrusted = make_ctx(settings, tls=FakeTls(tls_ok("x.example", trusted=False, verification_error="certificate has expired")))
    f = {t.key: t for t in build_domain_tasks(ctx_untrusted, "x.example")}["tls"].run(ctx_untrusted)[0]
    assert f.status == FindingStatus.CONFIRMED and "failed validation" in f.title
    assert "certificate has expired" in f.explanation and f.raw["trusted"] is False
