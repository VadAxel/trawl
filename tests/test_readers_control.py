"""Printers and controllers: PJL, Modbus, DNP3 and S7comm, read from a talk built here."""

import struct

from tests.test_readers_sql import fields, read, rows

UEL = b"\x1b%-12345X"
PJL = [(0, UEL + b"@PJL\r\n@PJL SET USERNAME=\"axel\"\r\n@PJL JOB NAME = \"Salaries.xlsx\"\r\n@PJL ENTER LANGUAGE=PCL\r\n" + b"\x1bE data" + UEL
        + b"@PJL EOJ\r\n" + UEL + b"@PJL COMMENT \"Username: grace; App Filename: plan.docx; 12-22\"\r\n@PJL ENTER LANGUAGE=PS\r\n%!PS"
        + UEL + b"@PJL FSDIRLIST NAME=\"0:\\\" ENTRY=1\r\n")]


def test_pjl():
    items = read("pjl", PJL)
    assert rows(items) == [("job Salaries.xlsx", "user axel"), ("job plan.docx", "user grace"),
                           ("FSDIRLIST NAME=\"0:\\\" ENTRY=1", "printer command")]
    assert fields(items[0])["language"] == "PCL"


def mb(unit, function, body):
    return struct.pack("!HHHBB", 1, 0, len(body) + 2, unit, function) + body


MODBUS = [(0, mb(1, 3, struct.pack("!HH", 0, 10))), (1, mb(1, 3, bytes(21))), (0, mb(1, 3, struct.pack("!HH", 40, 1))),
          (0, mb(1, 5, b"\x00\x07\xff\x00")), (1, mb(1, 0x85, b"\x02")), (0, mb(1, 6, struct.pack("!HH", 4, 1234))),
          (0, mb(1, 16, struct.pack("!HHBHH", 8, 2, 4, 5, 6))), (0, mb(1, 15, struct.pack("!HHBB", 0, 3, 1, 5))),
          (0, mb(1, 8, b"\x00\x01\x00\x00")), (0, mb(2, 5, b"\x00\x07\x00\x00"))]


def test_modbus():
    items = read("modbus", MODBUS)
    assert rows(items) == [
        ("read holding registers", "unit 1"), ("write coil 7 = on", "unit 1"), ("write coil refused", "unit 1, illegal data address"),
        ("write register 4 = 1234", "unit 1"), ("write registers 8-9 = 5 6", "unit 1"), ("write coils 0-2 = 101", "unit 1"),
        ("diagnostics, restart communications", "unit 1"), ("write coil 7 = off", "unit 2")]
    assert fields(items[0])["places"] == "0-9, 40" and fields(items[0])["times"] == "2"


def frame(target, source, body):
    out = b"\x05\x64" + bytes([len(body) + 5, 0xC4]) + struct.pack("<HH", target, source) + b"\x00\x00"
    for k in range(0, len(body), 16):
        out += body[k:k + 16] + b"\x00\x00"
    return out


BREAKER = b"\x0c\x01\x28\x01\x00\x05\x00\x81\x01" + bytes(9)
DNP3 = [(0, frame(10, 1, b"\xc0\xc0\x01\x3c\x02\x06")), (1, frame(1, 10, b"\xc0\xc0\x81\x00\x00")), (0, frame(10, 1, b"\xc1\xc1\x05" + BREAKER)),
        (0, frame(10, 1, b"\xc2\xc2\x0d")), (0, frame(10, 1, b"\xc3\xc3\x12\x5a\x01\x06"))]


def test_dnp3():
    items = read("dnp3", DNP3)
    assert rows(items) == [("read", "1 > 10"), ("answer", "10 > 1"), ("direct operate g12v1 point 5, pulse on, trip", "1 > 10"),
                           ("cold restart", "1 > 10"), ("stop application g90v1 all", "1 > 10")]
    assert fields(items[0])["places"] == "g60v2 all"


def s7(kind, body, data=b"", fault=b""):
    pdu = struct.pack("!BBHHHH", 0x32, kind, 0, 1, len(body), len(data)) + fault + body + data
    return struct.pack("!BBH", 3, 0, len(pdu) + 7) + b"\x02\xf0\x80" + pdu


def place(kind, count, base, area, at):
    return struct.pack("!BBBBHHB", 0x12, 10, 0x10, kind, count, base, area) + struct.pack("!I", at)[1:]


S7 = [(0, s7(1, b"\xf0\x00\x00\x01\x00\x01\x01\xe0")), (0, s7(1, b"\x04\x01" + place(2, 4, 1, 0x84, 80))),
      (1, s7(3, b"\x04\x01", b"\xff\x04\x00\x20\x00\x00\x00\x00", b"\x00\x00")),
      (0, s7(1, b"\x05\x01" + place(1, 1, 0, 0x82, 5), b"\x00\x03\x00\x01\x01")), (1, s7(3, b"\x05\x01", b"", b"\x81\x04")),
      (0, s7(1, b"\x29" + bytes(5) + b"\x09P_PROGRAM")), (0, s7(1, b"\x28" + bytes(6) + b"\xfd\x00\x00\x09P_PROGRAM")),
      (0, s7(7, b"\x00\x01\x12\x04\x11\x44\x01\x00", b"\xff\x09\x00\x04\x00\x11\x00\x00"))]


def test_s7comm():
    items = read("s7comm", S7)
    assert rows(items) == [
        ("set up communication", ""), ("read", ""), ("write Q0.5, 1 x bit = 01", ""), ("write refused", "error 0x8104"),
        ("stop", ""), ("program control start", ""), ("read system status", "CPU function")]
    assert fields(items[1])["places"] == "DB1.10.0, 4 x byte"


TALKS = {"pjl": (True, PJL), "modbus": (True, MODBUS), "dnp3": (True, DNP3), "s7comm": (True, S7)}
