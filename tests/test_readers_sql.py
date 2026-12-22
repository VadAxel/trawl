"""MySQL, PostgreSQL and MS SQL: the statements, the database, the errors."""

import struct
from types import SimpleNamespace

from py_func import extract


def talk(turns, tcp=True, opened=False):
    t = extract.Talk()
    t.tcp, t.opened = tcp, opened
    for side, body in turns:
        if tcp and t.chunks and t.chunks[-1][0] == side:
            t.chunks[-1][1] += body
        else:
            t.chunks.append([side, bytearray(body)])
    return t


def context():
    return SimpleNamespace(server="10.0.0.9", room=1 << 20, found=[],
                           assemble=lambda pieces: extract.assemble(pieces, 1 << 20))


def read(app, turns, tcp=True, **how):
    return extract.READERS[app](talk(turns, tcp, **how), context())


def rows(items, *kinds):
    return [(i["text"], i["info"]) for i in items if not kinds or i["kind"] in kinds]


def fields(found):
    return dict(found["fields"])


def my(seq, body):
    return struct.pack("<I", len(body))[:3] + bytes([seq]) + body


def greeting(able=0xFFFFFFFF & ~0x820):
    return my(0, b"\x0a8.4.0\x00" + bytes(12) + b"\x00" + struct.pack("<H", able & 0xFFFF) + b"\x21\x02\x00" + struct.pack("<H", able >> 16)
              + b"\x15" + bytes(10) + bytes(13))


def my_login(user, base, able=0x8A208 | 0x200):
    return my(1, struct.pack("<II", able, 1 << 24) + b"\x21" + bytes(23) + user + b"\x00\x14" + b"\x07" * 20 + base + b"\x00")


MYSQL = [(1, greeting()), (0, my_login(b"shop", b"orders")), (1, my(2, b"\x00\x00\x00\x02\x00\x00\x00")),
         (0, my(0, b"\x03SELECT *\nFROM cards")), (1, my(1, b"\xff\x7a\x04#42S02Table 'cards' doesn't exist")),
         (0, my(0, b"\x02archive")), (1, my(1, b"\x00\x00\x00\x02\x00\x00\x00")),
         (0, my(0, b"\x16SELECT ? + 1")), (1, my(1, b"\x00" + bytes(11))),
         (0, my(0, b"\x03SELECT 1")), (1, my(1, b"\x00\x00\x00\x02\x00\x00\x00")),
         (0, my(0, b"\x03SELECT 1") + my(0, b"\x01"))]


def test_mysql():
    items = read("mysql", MYSQL)
    assert rows(items) == [
        ("mysql shop", "8.4.0"), ("SELECT * FROM cards", "query"), ("error 1146: Table 'cards' doesn't exist", "error"),
        ("use archive", "command"), ("SELECT ? + 1", "prepared"), ("SELECT 1", "query"), ("quit", "command")]
    assert fields(items[0])["database"] == "orders"
    assert fields(items[5])["times"] == "2"


def test_mysql_attributes_stand_before_the_statement():
    able = 1 << 27 | 0x8A208
    head = b"\x03\x02\x01\x00\x01" + b"\xfe\x00\x02ab" + b"\x08\x00\x01n" + b"\x03xyz" + bytes(8)
    turns = [(1, greeting()), (0, my_login(b"u", b"", able)), (1, my(2, b"\x00" * 7)),
             (0, my(0, b"\x03\x00\x01SELECT 'none'")), (1, my(1, b"\x00" * 7)), (0, my(0, head + b"SELECT 'two'"))]
    assert rows(read("mysql", turns))[1:] == [("SELECT 'none'", "query"), ("SELECT 'two'", "query")]


def test_mysql_compressed_says_so():
    turns = [(1, greeting(0xFFFFFFFF)), (0, my_login(b"u", b"", 0x8A228)), (0, b"\x0a\x00\x00\x00\x00\x00\x00" + my(0, b"\x03SELECT"))]
    assert rows(read("mysql", turns), "note") == [("compressed MySQL session", "statements cannot be read")]


def test_mysql_goes_on_after_a_gap():
    t = talk([(0, my(0, b"\x03SELECT 1")), (1, my(1, b"\x00" * 7)), (0, b"\x40\x00\x00\x00\x03SELECT lost"), (1, my(1, b"\x00" * 7)),
              (0, my(0, b"\x03SELECT 3"))])
    t.gaps[0] = [[14, 2]]
    found = rows(extract.mysql(t, context()))
    assert ("SELECT 1", "query") in found and ("SELECT 3", "query") in found


def test_long_statement_is_cut():
    items = read("mysql", [(0, my(0, b"\x03SELECT '" + b"x" * 100000 + b"'"))])
    assert len(items[0]["text"]) == 400 and len(fields(items[0])["statement"]) == 4000


def pg(kind, body):
    return kind + struct.pack("!I", len(body) + 4) + body


def pg_start(**pairs):
    body = b"\x00\x03\x00\x00" + b"".join(k.encode() + b"\x00" + v + b"\x00" for k, v in pairs.items()) + b"\x00"
    return struct.pack("!I", len(body) + 4) + body


POSTGRES = [(0, pg_start(user=b"app", database=b"shop")), (1, pg(b"R", bytes(4)) + pg(b"Z", b"I")),
            (0, pg(b"Q", b"DROP TABLE t;\x00")), (1, pg(b"E", b"SERROR\x00C42P01\x00Mtable \"t\" does not exist\x00\x00") + pg(b"Z", b"I")),
            (0, pg(b"P", b"s1\x00SELECT $1\x00\x00\x00") + pg(b"B", bytes(8)) + pg(b"S", b"")), (1, pg(b"1", b""))]


def test_postgres():
    assert rows(read("postgres", POSTGRES, opened=True)) == [
        ("postgres app", "shop"), ("DROP TABLE t;", "query"), ("error 42P01: table \"t\" does not exist", "error"),
        ("SELECT $1", "prepared")]


def test_postgres_joined_midway():
    assert rows(read("postgres", POSTGRES[2:]))[0] == ("DROP TABLE t;", "query")


def tds(kind, body, last=1):
    return struct.pack("!BBHHBB", kind, last, len(body) + 8, 0, 1, 0) + body


def wide(s):
    return s.encode("utf-16-le")


HEADERS = struct.pack("<IIHQI", 22, 18, 2, 0, 1)


def tds_login(user, password, base):
    said = [wide("PC7"), wide(user), bytes((c >> 4 | c << 4 & 0xF0) ^ 0xA5 for c in wide(password)), wide("sqlcmd"), wide("db1"), b"",
            wide("ODBC"), b"", wide(base)]
    head, data = b"", b""
    for part in said:
        head += struct.pack("<HH", 94 + len(data), len(part) // 2)
        data += part
    body = struct.pack("<II", 0, 0x74000004) + bytes(28) + head
    body += bytes(94 - len(body)) + data
    return tds(0x10, struct.pack("<I", len(body)) + body[4:])


def tds_error(number, said):
    body = struct.pack("<IBBH", number, 1, 16, len(said)) + wide(said) + bytes(6)
    return b"\xaa" + struct.pack("<H", len(body)) + body


def nvarchar(name, value):
    return bytes([len(name)]) + wide(name) + b"\x00\xe7" + struct.pack("<H", 8000) + bytes(5) + struct.pack("<H", 2 * len(value)) + wide(value)


STATEMENT = tds(1, HEADERS + wide("SELECT name "), 0) + tds(1, wide("FROM sys.tables"))
MSSQL = [(0, tds_login("sa", "Pa55", "master")), (1, tds(4, tds_error(18456, "Login failed for user 'sa'."))),
         (0, STATEMENT), (1, tds(4, b"\xfd" + bytes(12) + tds_error(208, "Invalid object name"))),
         (0, tds(3, HEADERS + b"\xff\xff\x0a\x00\x00\x00" + nvarchar("", "SELECT @a") + nvarchar("", "@a int"))), (1, tds(4, b"\xfd" + bytes(12))),
         (0, tds(3, HEADERS + struct.pack("<H", 11) + wide("xp_cmdshell") + b"\x00\x00" + nvarchar("@c", "whoami")))]


def test_mssql():
    items = read("mssql", MSSQL)
    assert rows(items) == [
        ("mssql sa", "master"), ("sa / Pa55", "MS SQL 10.0.0.9 refused"), ("error 18456: Login failed for user 'sa'.", "error"),
        ("SELECT name FROM sys.tables", "query"), ("error 208: Invalid object name", "error"), ("SELECT @a", "sp_executesql"),
        ("exec xp_cmdshell 'whoami'", "call")]
    assert fields(items[0])["program"] == "sqlcmd" and fields(items[0])["client"] == "PC7"


TALKS = {"mysql": (True, MYSQL), "postgres": (True, POSTGRES), "mssql": (True, MSSQL)}
