import pytest

from modules import dns_lookup
from modules.analyzer import registered_domain_of


class Rdata:
    def __init__(self, text):
        self._text = text

    def to_text(self):
        return self._text


class MxRdata:
    preference = 10

    class exchange:
        @staticmethod
        def to_text():
            return "mail.example.net."


class TxtRdata:
    strings = [b"v=spf1 -all"]


def recording_resolver(asked):
    """A fake resolver that remembers which (name, type) was asked."""
    class Fake:
        def resolve(self, name, record_type):
            asked.append((name, record_type))

            return {"A": [Rdata("203.0.113.9")], "AAAA": [Rdata("2001:db8::1")], "MX": [MxRdata()],
                    "NS": [Rdata("ns1.example.net.")], "TXT": [TxtRdata()]}[record_type]

    return Fake


@pytest.fixture
def asked(monkeypatch):
    log = []
    monkeypatch.setattr(dns_lookup.dns.resolver, "Resolver", recording_resolver(log))
    return log


def test_subdomain_reads_mail_ns_and_txt_from_the_registered_domain(asked):
    result = dns_lookup.lookup_dns("www.example.com")

    assert sorted(asked) == sorted([
        ("www.example.com", "A"), ("www.example.com", "AAAA"),
        ("example.com", "MX"), ("example.com", "NS"), ("example.com", "TXT"),
    ])
    assert result["parent_domain"] == "example.com" and result["domain"] == "www.example.com"
    assert result["records"]["MX"] == ["10 mail.example.net."] and result["records"]["NS"] == ["ns1.example.net."]
    assert result["errors"] == []


def test_registered_domain_is_queried_as_it_is(asked):
    result = dns_lookup.lookup_dns("example.com")

    assert {name for name, _ in asked} == {"example.com"}
    assert result["parent_domain"] is None


def test_multi_part_endings_are_understood(asked):
    result = dns_lookup.lookup_dns("mail.example.co.uk")

    assert result["parent_domain"] == "example.co.uk"
    assert ("example.co.uk", "NS") in asked and ("mail.example.co.uk", "A") in asked


def test_hosts_without_a_registered_domain_are_left_alone(asked):
    result = dns_lookup.lookup_dns("localhost")

    assert {name for name, _ in asked} == {"localhost"} and result["parent_domain"] is None


def test_subdomain_and_apex_are_cached_separately(asked):
    dns_lookup.lookup_dns("www.example.com")
    dns_lookup.lookup_dns("example.com")
    dns_lookup.lookup_dns("www.example.com")

    assert len(asked) == 10                       # two real lookups of 5, the third came from the cache


def test_trailing_dot_and_capitals_do_not_matter(asked):
    first = dns_lookup.lookup_dns("WWW.Example.COM.")

    assert first["parent_domain"] == "example.com"


@pytest.mark.parametrize(
    "hostname, expected",
    [("www.google.com", "google.com"), ("google.com", "google.com"), ("a.b.c.example.co.uk", "example.co.uk"),
     ("sub.example.xyz", "example.xyz"), ("localhost", None), ("", None), (None, None), ("com", None)],
)
def test_registered_domain_of(hostname, expected):
    assert registered_domain_of(hostname) == expected


# ---------- the report says where the records came from ----------

def test_report_page_names_the_parent_domain(monkeypatch, tmp_path):
    import app as appmod

    monkeypatch.setenv("PHISHGUARD_DB", str(tmp_path / "t.db"))
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.setattr(appmod, "check_ssl_certificate", lambda h: appmod.ssl_failure(h))
    monkeypatch.setattr(dns_lookup.dns.resolver, "Resolver", recording_resolver([]))

    page = appmod.app.test_client().post("/", data={"url": "https://www.example.com"}).get_data(as_text=True)

    assert "Mail (MX), name server (NS) and text (TXT) records are read from" in page
    assert "example.net" in page


def test_pdf_names_the_parent_domain():
    from modules import report

    data = {"result": {"hostname": "www.example.com", "score": 0, "risk_level": "Low"},
            "dns": {"domain": "www.example.com", "parent_domain": "example.com", "errors": [],
                    "records": {"A": ["203.0.113.9"], "MX": ["10 mail.example.net."]}}}

    pypdf = pytest.importorskip("pypdf")
    import io
    text = "\n".join(p.extract_text() for p in pypdf.PdfReader(io.BytesIO(report.build_pdf(data))).pages)

    assert "MX, NS and TXT from" in text and "example.com" in text
