"""DCE/RPC on its own port, in datagrams and inside SMB pipes: interfaces and operations by name."""

import struct
import uuid

from tests.test_readers_sql import fields, read, rows, wide

SVCCTL, DRSUAPI, EPM = ("367abb81-9844-35f1-ad32-98f038001003", "e3514235-4b06-11d1-ab04-00c04fc2dcd2",
                        "e1af8308-5d1f-11c9-91a4-08002b14a0fa")
NDR = "8a885d04-1ceb-11c9-9fe8-08002b104860"
NDR64 = "71710533-beba-4937-8319-b5dbef9ccc36"


def pdu(kind, call, body, flags=3, auth=b""):
    return struct.pack("<BBBBIHHI", 5, 0, kind, flags, 0x10, 16 + len(body) + len(auth), max(0, len(auth) - 8), call) + body + auth


def bind(call, *interfaces):
    body = struct.pack("<HHIB3x", 4280, 4280, 0, len(interfaces))
    for n, (name, syntax) in enumerate(interfaces):
        body += struct.pack("<HBx", n, 1) + uuid.UUID(name).bytes_le + struct.pack("<I", 2) + uuid.UUID(syntax).bytes_le + struct.pack("<I", 2)
    return pdu(11, call, body)


def bound(call, *results):
    body = struct.pack("<HHI", 4280, 4280, 1) + struct.pack("<H", 4) + b"135\x00" + bytes(2) + struct.pack("<B3x", len(results))
    return pdu(12, call, body + b"".join(struct.pack("<HH", r, 0) + bytes(20) for r in results))


def ask(call, op, stub, context=0, auth=b""):
    return pdu(0, call, struct.pack("<IHH", len(stub), context, op) + stub, auth=auth)


def said(s, word="<I"):
    raw = wide(s + "\x00")
    head = b"".join(struct.pack(word, n) for n in (len(s) + 1, 0, len(s) + 1))
    return head + raw + bytes(-len(raw) % struct.calcsize(word))


CREATE = bytes(20) + said("PSEXESVC") + struct.pack("<I", 0x20004) + said("Remote exec") + struct.pack("<IIII", 0xF01FF, 16, 3, 0) + said("%SystemRoot%\\p.exe")
DCERPC = [(0, bind(1, (SVCCTL, NDR))), (1, bound(1, 0)), (0, ask(2, 15, struct.pack("<I", 1) + said("\\\\FS01"))), (1, pdu(2, 2, bytes(32))),
          (0, ask(3, 12, CREATE)), (1, pdu(2, 3, bytes(32))), (0, ask(4, 19, bytes(28))), (1, pdu(3, 4, bytes(8) + struct.pack("<II", 5, 0)))]


def test_service_is_created_and_started():
    items = read("dcerpc", DCERPC)
    assert rows(items) == [
        ("svcctl", "bind"), ("svcctl OpenSCManagerW", "\\\\FS01"),
        ("svcctl CreateServiceW", "PSEXESVC Remote exec %SystemRoot%\\p.exe"), ("svcctl StartServiceW", "access denied")]
    assert fields(items[2])["texts"].split("\n") == ["PSEXESVC", "Remote exec", "%SystemRoot%\\p.exe"]
    assert fields(items[0]) == {"interface": SVCCTL, "version": "2.0"}


def test_sealed_request_and_refused_bind():
    seal = struct.pack("<BBBBI", 9, 6, 0, 0, 1) + bytes(16)
    turns = [(0, bind(1, (DRSUAPI, NDR), (SVCCTL, NDR))), (1, bound(1, 0, 2)), (0, ask(2, 3, said("not text"), auth=seal))]
    assert rows(read("dcerpc", turns)) == [("drsuapi", "bind"), ("svcctl", "bind refused"), ("drsuapi GetNCChanges", "encrypted")]


def test_wider_counts_of_ndr64():
    turns = [(0, bind(1, (SVCCTL, NDR), (SVCCTL, NDR64))), (1, bound(1, 2, 0)), (0, ask(2, 16, bytes(24) + said("Spooler", "<Q"), 1))]
    assert rows(read("dcerpc", turns)) == [("svcctl", "bind"), ("svcctl OpenServiceW", "Spooler")]


def test_endpoint_mapper_names_what_is_wanted():
    tower = b"\x05\x00\x13\x00\x0d" + uuid.UUID(DRSUAPI).bytes_le + b"\x04\x00\x02\x00\x00\x00"
    assert rows(read("dcerpc", [(0, bind(1, (EPM, NDR))), (0, ask(2, 3, bytes(24) + tower))]))[1] == ("epm Map", "drsuapi")


def test_requests_in_datagrams():
    head = struct.pack("<BBBB4s", 4, 0, 0, 0, b"\x10\x00\x00\x00") + bytes(16) + uuid.UUID(SVCCTL).bytes_le + bytes(16)
    head += struct.pack("<IIIHHHHHBB", 0, 2, 0, 15, 0xFFFF, 0xFFFF, 0, 0, 0, 0)
    assert rows(read("dcerpc", [(0, head)], tcp=False)) == [("svcctl OpenSCManagerW", "")]


def smb2(cmd, mid, body, answer=False, status=0):
    msg = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 0, status, cmd, 1, 1 if answer else 0, 0, mid, 0, 5, 9) + bytes(16) + body
    return b"\x00" + struct.pack("!I", len(msg))[1:] + msg


PIPE = b"\x11" * 16


def write(mid, data, handle=PIPE):
    return smb2(9, mid, struct.pack("<HHIQ", 49, 112, len(data), 0) + handle + bytes(16) + data)


def transact(mid, data, answer=False):
    size = len(data)
    where = (0, 0, 112, size) if answer else (120, size, 0, 0)
    body = struct.pack("<HHI", 49 if answer else 57, 0, 0x11C017) + PIPE + struct.pack("<II", *where[:2])
    body += struct.pack("<IIII", *where[2:], 0, 0) if answer else struct.pack("<IIIIII", 0, 0, 0, 1024, 1, 0)
    return smb2(11, mid, body + data, answer)


SMB = [(0, write(1, bind(1, (SVCCTL, NDR)))), (1, smb2(9, 1, bytes(16), True)),
       (0, smb2(8, 2, struct.pack("<HHIQ", 49, 0, 1024, 0) + PIPE + bytes(16))),
       (1, smb2(8, 2, struct.pack("<HBBIII", 17, 80, 0, len(bound(1, 0)), 0, 0) + bound(1, 0), True)),
       (0, transact(3, ask(2, 12, CREATE))), (1, transact(3, pdu(3, 2, bytes(8) + struct.pack("<II", 5, 0)), True)),
       (0, write(4, b"\x05\x00 no call in this file, only its first bytes", b"\x22" * 16))]


def test_inside_an_smb2_pipe():
    assert rows(read("smb", SMB), "rpc") == [
        ("svcctl", "bind"), ("svcctl CreateServiceW", "PSEXESVC Remote exec %SystemRoot%\\p.exe, access denied")]


def smb1(cmd, mid, words, data, answer=False):
    msg = b"\xffSMB" + bytes([cmd]) + bytes(4) + bytes([0x80 if answer else 0]) + bytes(14) + struct.pack("<HHHH", 1, 7, 1, mid)
    msg += bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data
    return b"\x00" + struct.pack("!I", len(msg))[1:] + msg


def test_inside_an_smb1_transaction():
    def trans(mid, data):
        words = struct.pack("<HHHHBBHIHHHHHBBHH", 0, len(data), 0, 1024, 0, 0, 0, 0, 0, 0, 67, len(data), 67, 2, 0, 0x26, 0x4000)
        return smb1(0x25, mid, words, data)

    turns = [(0, trans(1, bind(1, (SVCCTL, NDR)))), (0, trans(2, ask(2, 15, said("FS01"))))]
    assert rows(read("smb", turns), "rpc") == [("svcctl", "bind"), ("svcctl OpenSCManagerW", "FS01")]


TALKS = {"dcerpc": (True, DCERPC), "smb": (True, SMB)}
