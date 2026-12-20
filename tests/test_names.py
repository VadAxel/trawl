"""Names as headers, URLs, mails and certificates give them: decoded for reading, made safe for saving."""

from py_func import extract
from tests.synth import CaptureWriter, certificate
from tests.test_extract import Conn, by_kind, got, opened


def test_clean_name_keeps_the_extension():
    assert extract.clean_name("x" * 300 + ".txt") == "x" * 76 + ".txt"
    assert extract.clean_name("\u5831\u544a.docx") == "file.docx"
    assert extract.clean_name("../../etc/passwd") == "passwd" and extract.clean_name(".htaccess") == "htaccess"
    assert extract.clean_name("") == "file" and extract.clean_name("budget 2026.xlsx") == "budget_2026.xlsx"


def test_disposition_names():
    name = extract.disposition_name
    assert name('attachment; filename="a;b.txt"') == "a;b.txt"
    assert name("attachment; filename*=UTF-8''%E2%82%AC%20rates%202026.pdf") == "\u20ac rates 2026.pdf"
    assert name('attachment; filename="old.txt"; filename*=UTF-8\'\'%C3%A5r.docx') == "\u00e5r.docx"
    assert name('attachment; filename="\u00e5\u00a0r.docx"'.encode("utf-8").decode("latin-1")) == "\u00e5\u00a0r.docx"
    assert name('attachment; filename="=?UTF-8?B?UmVjaG51bmcgTcOkcnouUERG?="') == "Rechnung M\u00e4rz.PDF"
    assert name("inline") == ""


def test_http_names_decoded(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, "10.0.0.5", "203.0.113.9", 40000, 80)
    c.c2s(b"GET /r%C3%A4ksm%C3%B6rg%C3%A5s%20(1).txt HTTP/1.1\r\nHost: h\r\n\r\n")
    c.s2c(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
    c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    files = by_kind(got(s, reader, 80)[0], "file")
    assert [(f["text"], f["name"]) for f in files] == [("r\u00e4ksm\u00f6rg\u00e5s (1).txt", "r_ksm_rg_s_1.txt")]


def test_mail_attachment_encoded_word():
    raw = (b"Subject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n"
           b"Content-Type: text/plain\r\n\r\nhi\r\n--b\r\nContent-Type: application/pdf\r\n"
           b"Content-Disposition: attachment; filename=\"=?UTF-8?B?UmVjaG51bmcgTcOkcnouUERG?=\"\r\n"
           b"Content-Transfer-Encoding: base64\r\n\r\nJVBERi0=\r\n--b--\r\n")
    files = by_kind(extract.mail_items(raw, "SMTP"), "file")
    assert [(f["text"], f["name"]) for f in files] == [("Rechnung M\u00e4rz.PDF", "Rechnung_M_rz.PDF")]


def test_cert_issuer_with_a_comma(monkeypatch):
    real = extract.x509.parse

    def parsed(der):
        c = real(der)
        c["issuer"] = "C=US, O=Foo\\, Inc., CN=Foo\\, Inc. CA"
        c["issuer_cn"] = "Foo, Inc. CA"
        return c

    monkeypatch.setattr(extract.x509, "parse", parsed)
    shown = extract.cert_item(certificate("www.example.test"), 0)
    assert shown["info"].startswith("Foo, Inc. CA · ")
