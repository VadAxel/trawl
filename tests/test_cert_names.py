from py_func import extract, x509
from tests import synth
from tests.synth import _der

C, O, CN, OU = "550406", "55040a", "550403", "55040b"
EV_L, EV_ST, EV_C = "2b0601040182373c020101", "2b0601040182373c020102", "2b0601040182373c020103"


def rdn_name(rdns):
    return _der(0x30, b"".join(_der(0x31, b"".join(_der(0x30, _der(0x06, bytes.fromhex(oid)) + _der(0x0C, v.encode()))
                                                   for oid, v in rdn)) for rdn in rdns))


def cert(subject, issuer):
    sig = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d01010b")) + b"\x05\x00")
    tbs = _der(0x30, _der(0xA0, b"\x02\x01\x02") + _der(0x02, b"\x01") + sig + rdn_name(issuer)
               + _der(0x30, _der(0x17, b"250101000000Z") + _der(0x17, b"350101000000Z"))
               + rdn_name(subject) + _der(0x30, sig + _der(0x03, bytes(140))))
    return _der(0x30, tbs + sig + _der(0x03, bytes(257)))


def test_values_are_escaped_as_rfc_4514_asks():
    got = x509.parse(cert([[(C, "US")], [(O, "Example, Inc.")], [(OU, '#a+b"c\\d<e>f;g ')], [(CN, " x ")]],
                          [[(O, "plain")]]))
    assert got["subject"] == 'CN=\\ x\\ , OU=\\#a\\+b\\"c\\\\d\\<e\\>f\\;g\\ , O=Example\\, Inc., C=US'
    assert got["issuer"] == "O=plain"


def test_escaping_of_edges():
    assert [x509.escaped(v) for v in ("", " ", "  ", "a#b", "#", "a b")] == ["", "\\ ", "\\ \\ ", "a#b", "\\#", "a b"]


def test_common_name_with_a_comma_is_whole():
    got = x509.parse(synth.certificate("Foo, Bar", issuer="Example, Inc."))
    assert got["cn"] == "Foo, Bar"
    assert got["issuer_cn"] == "Example, Inc. R3"
    assert got["issuer"] == "CN=Example\\, Inc. R3, O=Example\\, Inc., C=US"


def test_most_specific_common_name_and_fallbacks():
    got = x509.parse(cert([[(CN, "root")], [(O, "o")], [(CN, "leaf")]], [[(O, "CN=fake, O=x")]]))
    assert got["cn"] == "leaf" and got["issuer_cn"] == ""
    assert got["issuer"] == "O=CN=fake\\, O=x"
    assert x509.parse(cert([[(O, "only")]], [[(O, "i")]]))["cn"] == "O=only"


def test_multi_valued_rdn_joined_with_plus():
    got = x509.parse(cert([[(C, "SE")], [(CN, "a+b"), (OU, "unit")]], [[(CN, "ca")]]))
    assert got["subject"] == "CN=a\\+b+OU=unit, C=SE"
    assert got["cn"] == "a+b"


def test_ev_jurisdiction_names():
    got = x509.parse(cert([[(EV_C, "US")], [(EV_ST, "Delaware")], [(EV_L, "Wilmington")], [(CN, "ev.example")]],
                          [[(CN, "ca")]]))
    assert got["subject"] == "CN=ev.example, jurisdictionL=Wilmington, jurisdictionST=Delaware, jurisdictionC=US"


def test_cert_item_shows_the_issuer_common_name_whole():
    shown = extract.cert_item(synth.certificate("shop.example", issuer="Foo, Inc."), 0)
    assert shown["text"] == "shop.example"
    assert shown["info"].startswith("Foo, Inc. R3 · ")
