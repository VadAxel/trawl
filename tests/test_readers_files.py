"""ONC RPC: port map, mount and NFS, with what was read and written as files."""

import struct

from py_func import extract
from tests.test_readers_sql import context, fields, read, rows, talk


def n4(*values):
    return struct.pack("!%dI" % len(values), *values)


def opaque(raw):
    return n4(len(raw)) + raw + bytes(-len(raw) % 4)


def record(body):
    return n4(0x80000000 | len(body)) + body


def call(xid, program, version, proc, args, user=0):
    who = n4(1) + opaque(b"pc7") + n4(user, 0, 0)
    return n4(xid, 0, 2, program, version, proc, 1) + opaque(who) + n4(0, 0) + args


def answer(xid, results):
    return n4(xid, 1, 0, 0, 0, 0) + results


def attributes(size):
    return n4(1) + bytes(20) + struct.pack("!Q", size) + bytes(56)


ROOT, FILE, NEW = b"R" * 8, b"F" * 8, b"N" * 8
NFS = 100003
SUNRPC = [
    (0, record(call(1, 100005, 3, 1, opaque(b"/export")))), (1, record(answer(1, n4(0) + opaque(ROOT) + n4(1, 1)))),
    (0, record(call(2, NFS, 3, 3, opaque(ROOT) + opaque(b"pay.pdf"), 1000))), (1, record(answer(2, n4(0) + opaque(FILE) + attributes(12)))),
    (0, record(call(3, NFS, 3, 6, opaque(FILE) + struct.pack("!QI", 0, 8), 1000))),
    (1, record(answer(3, n4(0) + attributes(12) + n4(8, 0) + opaque(b"%PDF-1.4")))),
    (0, record(call(4, NFS, 3, 6, opaque(FILE) + struct.pack("!QI", 8, 8), 1000))),
    (1, record(answer(4, n4(0) + attributes(12) + n4(4, 1) + opaque(b"rest")))),
    (0, record(call(5, NFS, 3, 8, opaque(ROOT) + opaque(b"new.txt") + bytes(32)))), (1, record(answer(5, n4(0, 1) + opaque(NEW) + n4(0)))),
    (0, record(call(6, NFS, 3, 7, opaque(NEW) + struct.pack("!QII", 0, 5, 2) + opaque(b"hello")))), (1, record(answer(6, n4(0) + bytes(24)))),
    (0, record(call(7, NFS, 3, 12, opaque(ROOT) + opaque(b"old")))), (1, record(answer(7, n4(13) + bytes(8))))]


def test_nfs_3_over_tcp():
    items = read("sunrpc", SUNRPC)
    assert rows(items, "rpc", "nfs") == [
        ("user 0 on pc7", "group 0"), ("/export", "mount"), ("user 1000 on pc7", "group 0"), ("/export/pay.pdf", "lookup"),
        ("/export/new.txt", "create"), ("/export/old", "remove, access denied")]
    got = {i["text"]: i for i in items if i["kind"] == "file"}
    assert got["/export/pay.pdf"]["data"] == b"%PDF-1.4rest" and "download" in got["/export/pay.pdf"]["info"]
    assert got["/export/new.txt"]["data"] == b"hello" and "complete" not in fields(got["/export/new.txt"])


def test_part_of_a_file_says_so():
    items = read("sunrpc", SUNRPC[:6])
    assert fields(items[-1])["complete"] == "no" and fields(items[-1])["missing"] == "4 B: 8-11"


def test_record_in_two_fragments():
    whole = call(1, 100005, 3, 1, opaque(b"/export"))
    turns = [(0, n4(20) + whole[:20] + record(whole[20:])), (1, record(answer(1, n4(0) + opaque(ROOT) + n4(0))))]
    assert ("/export", "mount") in rows(read("sunrpc", turns))


def test_port_map_and_nfs_2_in_datagrams():
    handle = b"H" * 32
    turns = [(0, call(1, 100000, 2, 3, n4(100003, 3, 6, 0))), (1, answer(1, n4(2049))),
             (0, call(2, NFS, 2, 4, handle + opaque(b"a.txt"))), (1, answer(2, n4(0) + b"A" * 32 + bytes(68))),
             (0, call(3, NFS, 2, 6, b"A" * 32 + n4(0, 100, 0))), (1, answer(3, n4(0) + bytes(20) + n4(3) + bytes(44) + opaque(b"abc")))]
    items = read("sunrpc", turns, tcp=False)
    assert ("portmap where is nfs v3 tcp", "port 2049") in rows(items) and ("a.txt", "lookup") in rows(items)
    assert items[-1]["data"] == b"abc" and items[-1]["name"] == "a.txt"


def test_nfs_4_compound():
    asked = opaque(b"") + n4(0, 5, 24, 15) + opaque(b"home") + n4(18, 0, 1, 0) + bytes(8) + opaque(b"o") + n4(0, 0) + opaque(b"id_rsa")
    asked += n4(10, 25) + bytes(16) + struct.pack("!QI", 0, 99)
    told = n4(0) + opaque(b"") + n4(5, 24, 0, 15, 0, 18, 0) + bytes(36) + n4(0, 0, 0) + n4(10, 0) + opaque(FILE) + n4(25, 0, 1) + opaque(b"KEY")
    items = read("sunrpc", [(0, record(call(1, NFS, 4, 1, asked)))] + [(1, record(answer(1, told)))])
    assert rows(items, "nfs") == [("/home", "lookup"), ("/home/id_rsa", "open")]
    assert items[-1]["text"] == "/home/id_rsa" and items[-1]["data"] == b"KEY"


def test_call_without_an_answer_and_a_write_far_out():
    far = record(call(6, NFS, 3, 7, opaque(NEW) + struct.pack("!QII", 1 << 60, 5, 2) + opaque(b"hello")))
    items = extract.sunrpc(talk([(0, far + SUNRPC[2][1])]), context())
    assert ("pay.pdf", "lookup") in rows(items)
    assert all(len(i.get("data", b"")) == 0 for i in items)


TALKS = {"sunrpc": (True, SUNRPC)}
