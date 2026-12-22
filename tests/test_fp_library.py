"""Labels of known fingerprints: the lists, the scripts that write them, evidence and fpname:."""

import importlib
import os

import pytest

from py_func import engine_py, enrich, session
from py_func.store import Store
from tests import synth
from tests.test_engines import BANNER, LISTS, Talk

DATABASE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "database")
JA3_LIST = '''"Copyright (c) 2017 salesforce.com inc.
All rights reserved.
For full license text see LICENSE.txt",
61d50e7771aee7f2f4b89a7200b4d45e,"AcroCEF"
eb149984fc9c44d85ed7f12c90d818be,"Amazon Music,Dreamweaver,Spotify"
61d50e7771aee7f2f4b89a7200b4d45e,"AcroCEF,Other # one"
nothash,"No"
'''
HASSH_HEAD = "image,imageVersion,sshClient,sshClientVersion,clientIdentificationString,hassh,hasshVersion,hasshAlgorithms\n"
FOXIO_LIST = """Application,Library,Device,OS,ja4,ja4s,ja4h,ja4x,ja4t,ja4tscan,Notes
Chrome,Chromium,,Windows,t13d1516h2_8daaf6152771_02713d6af862,,,,,,"a, b"
Sliver Agent,Go,,,t13d190900_9dc949149365_97f8aa674fd9,t130200_1301_a56c5b993250,,,,,
Cobalt Strike beacon,,,,,,ge11cn060000_4e59edc1297a_4da5efaf0cbd,2166164053c1_2166164053c1_30d204a01551,,,
,,Router,Linux,,,,,64240_2-1-3-1-1-4_1460_8,28960_2-4-8-1-3_1460_3,
"""
ABUSE_LIST = """################
# ja3_md5,Firstseen,Lastseen,Listingreason
b386946a5a44d1ddcc843bc75336dfce,2017-07-14 18:08:15,2019-07-27 20:42:54,Dridex
"""


@pytest.fixture
def scripts(monkeypatch):
    monkeypatch.syspath_prepend(DATABASE)
    return importlib.import_module("build_fp"), importlib.import_module("fetch_fp")


@pytest.fixture(scope="module")
def capture(tmp_path_factory):
    folder = tmp_path_factory.mktemp("fp")
    path = str(folder / "fp.pcap")
    talk = Talk(path)
    talk.tcp(1.0, True, 0x02)
    talk.tcp(1.1, True, 0x18, synth.tls_client_hello("known.example", profile=synth.PROFILES[0]), seq=2)
    for sport, dport in ((40001, 22), (40002, 9999)):
        talk.sport, talk.dport = sport, dport
        talk.tcp(2.0, True, 0x02)
        talk.tcp(2.1, True, 0x18, (BANNER[0] + synth.ssh_kexinit(LISTS)) if dport == 22 else b"plain text", seq=2)
    talk.w.close()
    engine_py.scan(path, str(folder / "out"))
    return str(folder / "out"), path


@pytest.fixture
def opened(capture, tmp_path, monkeypatch):
    out, path = capture
    bundled, own = tmp_path / "bundled", tmp_path / "own"
    bundled.mkdir()
    own.mkdir()
    monkeypatch.setattr(enrich, "DATABASE_DIR", str(bundled))
    monkeypatch.setenv("TRAWL_CONFIG", str(own))

    def start(**texts):
        for name, text in texts.items():
            where, _, stem = name.partition("_")
            ((bundled if where == "bundled" else own) / (stem + ".txt")).write_text(text, encoding="utf-8")
        return session.open_session(Store(out), path)
    return start


def _streams(se):
    ports = {se.store.bp[i]: i for i in range(se.n)}
    return ports[443], ports[22], ports[9999]


def _values(se):
    s = se.store
    tls, ssh, _ = _streams(se)
    return s.strings[s.ja3[tls]], s.strings[s.ja4[tls]], s.strings[s.hassh[ssh]]


def test_format(tmp_path):
    path = tmp_path / "list.txt"
    path.write_text("\ufeff# head\nABC one two # rest\n\nja3:abc  three\nja4:t1_x\n#x y\n", encoding="utf-8")
    table = session.load_badfp(str(path), str(tmp_path / "missing.txt"))
    assert table == {"abc": {"": "one two", "ja3": "three"}, "t1_x": {"ja4": ""}}
    assert session._label(table, "ja3", "abc") == "three" and session._label(table, "hassh", "ABC") == "one two"
    assert session._label(table, "ja4", "t1_x") == "" and session._label(table, "ja3", "t1_x") is None


def test_later_list_wins(tmp_path):
    first, second = tmp_path / "a.txt", tmp_path / "b.txt"
    first.write_text("ja3:aa old\nbb old\ncc old\n")
    second.write_text("aa new\nja3:bb new\ndd new\n")
    assert session.load_badfp(str(first), str(second)) == {
        "aa": {"": "new"}, "bb": {"": "old", "ja3": "new"}, "cc": {"": "old"}, "dd": {"": "new"}}


def test_config_folder(monkeypatch):
    monkeypatch.setenv("TRAWL_CONFIG", "/some/where")
    assert enrich.config_dir() == "/some/where"
    monkeypatch.delenv("TRAWL_CONFIG")
    assert enrich.config_dir() == os.path.join(os.path.expanduser("~"), ".config", "trawl")


def test_evidence_and_filter(opened):
    se = opened()
    tls, ssh, plain = _streams(se)
    ja3, ja4, hassh = _values(se)
    assert ja3 and ja4 and hassh
    assert se._labels_of(tls) == [] and list(se.match("fpname:a")) == []

    se = opened(bundled_fp="ja3:%s AcroCEF\nhassh:%s openssh 9.6, other\nja4s:%s wrong kind\n" % (ja3, hassh, ja4))
    assert se.evidence(tls)[-1] == "ja3 %s…: AcroCEF" % ja3[:8]
    assert se.evidence(ssh)[-1] == "hassh %s…: openssh 9.6, other" % hassh[:8]
    assert not any("…" in line for line in se.evidence(plain))
    assert list(se.match("fpname:acro")) == [tls] and list(se.match('fpname:"OPENSSH 9"')) == [ssh]
    assert sorted(se.match("fpname:acro,openssh")) == sorted((tls, ssh)) and sorted(se.match("-fpname:acro")) == sorted((ssh, plain))
    assert not list(se.match('fpname:"wrong kind"')) and not list(se.match("is:badfp"))
    with pytest.raises(session.FilterError, match="fpname"):
        se.match("fpnam:acro")


def test_own_lists_add_and_win(opened):
    ja3, ja4, hassh = _values(opened())
    se = opened(bundled_fp="ja3:%s Old\n" % ja3, own_fp="%s Mine\nhassh:%s Added\n" % (ja3, hassh),
                bundled_badfp="# empty\n", own_badfp="ja4:%s Dridex\nja3:%s nothing\n" % (ja4, hassh))
    tls, ssh, _ = _streams(se)
    assert se._labels_of(tls) == ["badfp: ja4 %s… Dridex" % ja4[:8], "ja3 %s…: Mine" % ja3[:8]]
    assert se._labels_of(ssh) == ["hassh %s…: Added" % hassh[:8]]
    assert list(se.match("is:badfp")) == [tls] == list(se.match("fpname:dridex")) == list(se.match("fpname:mine"))
    assert not list(se.match("fpname:old")) and not list(se.match("fpname:nothing"))
    assert [row[7] for row in se.groups("is:badfp", "ja4")["rows"]] == ["Dridex"]


def test_bad_without_a_label(opened):
    ja3 = _values(opened())[0]
    se = opened(bundled_badfp=ja3.upper() + "\n")
    tls = _streams(se)[0]
    assert list(se.match("is:badfp")) == [tls] and se._labels_of(tls) == ["badfp: ja3 %s…" % ja3[:8]]


def test_opening_does_not_look_labels_up(opened, monkeypatch):
    seen = []
    real = session._labelled
    monkeypatch.setattr(session, "_labelled", lambda strings, *tables: seen.append(tables) or real(strings, *tables))
    se = opened(bundled_fp="ja3:%s x\n" % ("0" * 32))
    assert seen == [({},)]
    se.match("fpname:x")
    se.match("fpname:=x")
    assert len(seen) == 2


def test_build_from_both_lists(scripts, tmp_path, monkeypatch, capsys):
    build, _ = scripts
    rows = ['ubuntu,"16.04","openssh-client","1:7.2p2-4ubuntu2.4","SSH",%s,"1.0","a,b;c"' % ("a" * 32),
            'alpine,"3.4","openssh-client","7.2_p2-r5","SSH",%s,"1.0","a"' % ("a" * 32)]
    rows += ['python,"%d",paramiko,"2.%d.0","SSH",%s,"1.0","a"' % (i, i, "b" * 32) for i in range(30)]
    ja3, hassh = tmp_path / "ja3.csv", tmp_path / "hassh.csv"
    ja3.write_text(JA3_LIST)
    hassh.write_text(HASSH_HEAD + "\n".join(rows + rows[:1]) + "\n")
    monkeypatch.setattr(build, "__file__", str(tmp_path / "build_fp.py"))
    assert build.main(["build_fp.py", str(ja3), str(hassh)]) == 0 and "2 ja3, 2 hassh" in capsys.readouterr().out
    lines = (tmp_path / "fp.txt").read_text().splitlines()
    assert "ja3:61d50e7771aee7f2f4b89a7200b4d45e AcroCEF, Other one" in lines
    assert "ja3:eb149984fc9c44d85ed7f12c90d818be Amazon Music, Dreamweaver, Spotify" in lines
    assert "hassh:%s openssh-client 7.2p2 (ubuntu 16.04), openssh-client 7.2p2 (alpine 3.4)" % ("a" * 32) in lines
    capped = next(line for line in lines if line.startswith("hassh:b"))
    assert capped.endswith(" +27") and len(capped) < 150
    assert build.main(["build_fp.py", str(hassh), str(ja3)]) == 1


def test_bundled_list():
    table = session.load_badfp(os.path.join(DATABASE, "fp.txt"))
    assert session._label(table, "ja3", "61d50e7771aee7f2f4b89a7200b4d45e") == "AcroCEF"
    kinds = [kind for of in table.values() for kind in of]
    assert set(kinds) == {"ja3", "hassh"} and all(label for of in table.values() for label in of.values())
    with open(os.path.join(DATABASE, "fp.txt"), encoding="utf-8") as fh:
        head = fh.read(1000)
    for name in ("ja3", "hassh"):
        assert "https://github.com/salesforce/" + name in head
        assert os.path.exists(os.path.join(DATABASE, "LICENSE-salesforce-%s.txt" % name))


def test_fetched_lists_are_parsed(scripts):
    _, fetch = scripts
    known, bad = fetch.parse_foxio(FOXIO_LIST.splitlines())
    assert known == {"ja4:t13d1516h2_8daaf6152771_02713d6af862": "Chrome (Chromium, Windows)",
                     "ja4t:64240_2-1-3-1-1-4_1460_8": "Router (Linux)", "ja4ts:28960_2-4-8-1-3_1460_3": "Router (Linux)"}
    assert bad == {"ja4:t13d190900_9dc949149365_97f8aa674fd9": "Sliver Agent (Go)",
                   "ja4s:t130200_1301_a56c5b993250": "Sliver Agent (Go)",
                   "ja4h:ge11cn060000_4e59edc1297a_4da5efaf0cbd": "Cobalt Strike beacon",
                   "ja4x:2166164053c1_2166164053c1_30d204a01551": "Cobalt Strike beacon"}
    assert fetch.BAD.search("Qakbot C2") and not fetch.BAD.search("Accurate Browser")
    assert fetch.parse_abuse(ABUSE_LIST.splitlines()) == ({}, {"ja3:b386946a5a44d1ddcc843bc75336dfce": "Dridex"})


def test_fetch_keeps_own_entries(scripts, tmp_path, monkeypatch, capsys):
    _, fetch = scripts
    folder = tmp_path / "new" / "trawl"
    monkeypatch.setenv("TRAWL_CONFIG", str(folder))
    answers = {fetch.SOURCES[0][1]: FOXIO_LIST, fetch.SOURCES[1][1]: ABUSE_LIST}

    def download(url):
        said = capsys.readouterr().out
        assert url != fetch.SOURCES[0][1] or ("non-commercial" in said and "terms of use" in said and "your own use" in said)
        return answers[url].splitlines()
    monkeypatch.setattr(fetch, "download", download)
    assert fetch.main() == 0
    own = folder / "badfp.txt"
    own.write_text(own.read_text() + "ja3:b386946a5a44d1ddcc843bc75336dfce Mine\n")
    before = own.read_text()
    assert fetch.main() == 0
    table = session.load_badfp(str(own))
    assert sorted(own.read_text().splitlines()) == sorted(before.splitlines())
    assert table["b386946a5a44d1ddcc843bc75336dfce"] == {"ja3": "Mine"} and len(table) == 5
    kept = own.read_text().splitlines()
    answers[fetch.SOURCES[1][1]] = "<html>"
    assert fetch.main() == 1 and "abuse.ch: failed, no entries" in capsys.readouterr().out
    assert sorted(own.read_text().splitlines()) == sorted(kept)
