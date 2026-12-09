import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.collectors import certstream
from app.collectors.parsers import parse_certstream_message, parse_crtsh, parse_domain_lines
from app.matching.loader import build_matcher

FIX = Path(__file__).parent / "fixtures"


def test_parse_certstream_lite():
    msg = json.loads((FIX / "certstream_lite.json").read_text(encoding="utf-8"))
    domains, cert = parse_certstream_message(msg)
    assert "kayseri-sosyalyardim.online" in domains
    assert cert["issuer_org"] == "Let's Encrypt"
    assert cert["sha256"].count(":") == 31
    assert cert["ct_log"] == "Google 'Argon2026h1' log"


def test_parse_certstream_ignores_heartbeat():
    assert parse_certstream_message({"message_type": "heartbeat"}) is None


def test_handle_message_dispatches_only_candidates(monkeypatch):
    m = build_matcher(with_db=False)
    monkeypatch.setattr(certstream, "get_matcher", lambda: m)
    sent = []
    stats = certstream.Stats()
    raw = (FIX / "certstream_lite.json").read_text(encoding="utf-8")
    n = certstream.handle_message(raw, stats, lambda fqdn, data: sent.append(fqdn))
    # *.kayseri-sosyalyardim.online ve kayseri-sosyalyardim.online tek aday; kayseri.bel.tr ve masum ad elenir
    assert sent == ["kayseri-sosyalyardim.online"]
    assert n == 1 and stats.names == 4 and stats.candidates == 1


def test_handle_message_bad_json():
    assert certstream.handle_message("{bozuk", certstream.Stats(), lambda *a: None) == 0


def test_parse_crtsh_filters_old_and_splits_names():
    entries = json.loads((FIX / "crtsh.json").read_text(encoding="utf-8"))
    now = datetime(2026, 12, 9, 12, tzinfo=UTC)
    names = [n for n, _ in parse_crtsh(entries, lookback_days=3, now=now)]
    assert "kayseri-destek-basvuru.com" in names
    assert "www.kayseri-destek-basvuru.com" in names
    assert "eski-kayseri-site.com" not in names        # 3 günden eski
    assert not any("@" in n for n in names)


def test_parse_crtsh_lookback_window():
    now = datetime.now(UTC)
    entries = [{"name_value": "a.com", "entry_timestamp": (now - timedelta(days=1)).isoformat()},
               {"name_value": "b.com", "entry_timestamp": (now - timedelta(days=10)).isoformat()}]
    assert [n for n, _ in parse_crtsh(entries, 3, now)] == ["a.com"]


def test_parse_domain_lines():
    text = "# yorum\nkayseri-destek.com\n\n\"kayseri-yardim.site\",2026-12-08\nfoo bar\nornek.net  1\n"
    assert list(parse_domain_lines(text)) == ["kayseri-destek.com", "kayseri-yardim.site", "ornek.net"]
