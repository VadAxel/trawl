"""What the scan marks on its way: logins sent in the clear and time that runs backwards, in both engines."""

import os

import pytest

from py_func import engine_py
from py_func.proto import APPS
from py_func.store import Store
from tests import synth
from tests.test_engines import CORE, Talk

pytestmark = pytest.mark.skipif(
    not os.path.exists(CORE), reason="Rust core not built (run: cargo build --release in core/)")

FORM = "Content-Type: application/x-www-form-urlencoded"
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
DENIED = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n"
WILL = b"\xff\xfd\x18\xff\xfd\x20"
WONT = b"\xff\xfb\x18\xff\xfb\x1f"


def _request(method="GET", headers=(), body=b"", eol="\r\n"):
    lines = ("%s /a HTTP/1.1" % method, "Host: mark.example") + tuple(headers)
    return (eol.join(lines) + eol + eol).encode() + body


def _login_seen(tmp_path, tag, said, dport=80):
    """One connection of (to the server, bytes) in turn -> its name and whether a login was marked."""
    talk = Talk(str(tmp_path / (tag + ".pcap")), dport=dport)
    t = 1700000000.0
    talk.tcp(t, True, 0x02, syn=synth._SYN_WIN11)
    talk.tcp(t + 0.001, False, 0x12, syn=synth._SYN_LINUX)
    seq = {True: 1, False: 1}
    for to_server, data in said:
        t += 0.01
        talk.tcp(t, to_server, 0x18, data, seq=seq[to_server])
        seq[to_server] += len(data)
    talk.check(tmp_path, tag=tag)
    st = Store(os.path.join(str(tmp_path), tag + "-py"))
    return APPS[st.app[0]], bool(st.mark[0] & engine_py.LOGIN)


def _typed(text):
    """Keys sent one at a time, each echoed by the server."""
    return [step for key in text for step in ((True, bytes([key])), (False, bytes([key])))]


TELNET = [
    ("lines", [(False, WILL), (True, WONT), (False, b"\r\nUser Access Verification\r\n\r\nUsername: "),
               (True, b"netadmin\r\n"), (False, b"Password: "), (True, b"secret\r\n")], True),
    ("keys", [(False, WILL), (True, WONT), (False, b"login: ")] + _typed(b"a-long-user-name\r") +
     [(False, b"\r\npassword:"), (True, b"s")], True),
    ("banner", [(False, WILL), (True, WONT), (False, b"#" * 300 + b"\r\nPassword: ")], True),
    ("open", [(False, WILL), (True, WONT), (False, b"Linux 6.1\r\n$ "), (True, b"ls\r\n"), (False, b"a b\r\n$ ")], False),
]


@pytest.mark.parametrize("tag, said, seen", TELNET, ids=[case[0] for case in TELNET])
def test_telnet_password_prompt_marks_a_login(tmp_path, tag, said, seen):
    assert _login_seen(tmp_path, tag, said, dport=23) == ("telnet", seen)


BASIC = "Authorization: Basic YTpi"
HTTP = [
    ("basic-after-401", [(True, _request()), (False, DENIED), (True, _request(headers=(BASIC,)))], True),
    ("proxy-basic-later", [(True, _request()), (False, OK), (True, _request(headers=("Proxy-" + BASIC,)))], True),
    ("basic-bare-lf", [(True, _request(eol="\n")), (False, DENIED), (True, _request(headers=(BASIC,), eol="\n"))], True),
    ("basic-first-bare-lf", [(True, _request(headers=(BASIC.lower(),), eol="\n"))], True),
    ("digest", [(True, _request()), (False, DENIED), (True, _request(headers=("Authorization: Digest username=a",)))], False),
    ("form-first", [(True, _request("POST", (FORM,), b"username=anna&password=x"))], True),
    ("form-later", [(True, _request()), (False, OK), (True, _request("POST", (FORM,), b"user=a&PWD=x"))], True),
    ("form-bare-lf", [(True, _request("POST", (FORM.lower(),), b"log=a&user_pass=x", eol="\n"))], True),
    ("form-next-segment", [(True, _request("POST", (FORM,))), (True, b"login=a&passwd=x")], True),
    ("form-after-continue", [(True, _request()), (False, OK), (True, _request("POST", (FORM, "Expect: 100-continue"))),
                             (False, b"HTTP/1.1 100 Continue\r\n\r\n"), (True, b"a=1&pass=x")], True),
    ("form-search", [(True, _request("POST", (FORM,), b"q=passport+office&page=2"))], False),
    ("form-search-next", [(True, _request("POST", (FORM,))), (True, b"q=password"), (True, _request())], False),
    ("json", [(True, _request("POST", ("Content-Type: application/json",), b'{"password":"x"}'))], False),
    ("answer", [(True, _request()), (False, OK[:-2] + b"\nAuthorization: Basic YTpi\n\npassword=x")], False),
]


@pytest.mark.parametrize("tag, said, seen", HTTP, ids=[case[0] for case in HTTP])
def test_http_login_in_any_request_of_a_connection(tmp_path, tag, said, seen):
    assert _login_seen(tmp_path, tag, said) == ("http", seen)


def _stamped(tmp_path, tag, stamps):
    talk = Talk(str(tmp_path / (tag + ".pcap")), dport=9)
    for ts in stamps:
        talk.udp(1700000000.0 + ts, True)
    talk.check(tmp_path, tag=tag)
    return Store(os.path.join(str(tmp_path), tag + "-py")).meta


@pytest.mark.parametrize("stamps, count, step, warning", [
    ((0, 1, 2, 2, 3), 0, 0.0, None),
    ((0, 1, 0.75, 2), 1, 0.25, "1 packet out of time order, largest step back 250 ms"),
    ((10, 11, 10.5, 12, 3, 13), 2, 9.0, "2 packets out of time order, largest step back 9 s"),
    ((0, 600, 0, 86400 * 3, 0), 2, 259200.0, "2 packets out of time order, largest step back 3 days"),
    ((1e9, 0), 1, 1e9, "1 packet out of time order, largest step back 31 years"),
])
def test_time_that_steps_backwards_is_counted(tmp_path, stamps, count, step, warning):
    meta = _stamped(tmp_path, "t%d" % len(stamps), stamps)
    assert (meta["backwards"], meta["back_step"]) == (count, step)
    assert meta["warnings"] == ([warning] if warning else [])


def test_time_steps_are_said_in_plain_units():
    said = [engine_py._span(s) for s in (0.0000005, 0.001, 0.9996, 1, 119.9, 120, 7199, 7200, 172799, 172800, 63072000)]
    assert said == ["under 1 ms", "1 ms", "999 ms", "1 s", "119 s", "2 min", "119 min", "2 h", "47 h", "2 days", "2 years"]
