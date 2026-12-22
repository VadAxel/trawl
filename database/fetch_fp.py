"""Download two more fingerprint lists into your own files, ~/.config/trawl/fp.txt and badfp.txt.

    python database/fetch_fp.py

TRAWL_CONFIG names another folder. Entries you wrote yourself are kept and win over the downloaded ones.
"""

import csv
import os
import re
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

from build_fp import MD5, as_lines, entries, write
from py_func.enrich import config_dir

COLUMNS = {"ja4": "ja4", "ja4s": "ja4s", "ja4h": "ja4h", "ja4x": "ja4x", "ja4t": "ja4t", "ja4tscan": "ja4ts"}
VALUE = re.compile(r"[0-9A-Za-z-]+(?:_[0-9A-Za-z-]+)+")
BAD = re.compile(r"(?i:cobalt ?strike|sliver|metasploit|meterpreter|havoc|mythic|brute ?ratel|evilginx|beacon|implant"
                 r"|qakbot|qbot|icedid|pikabot|darkgate|lumma|trickbot|emotet|dridex|malware|trojan|botnet|ransom|stealer"
                 r"|backdoor)|\bC2\b|RAT\b")
SIZE_LIMIT = 20_000_000
TIMEOUT = 30


def parse_foxio(lines):
    """-> (known, bad)"""
    found = {}
    for row in csv.DictReader(lines):
        row = {key.strip().lower(): (value or "").strip() for key, value in row.items() if isinstance(key, str)}
        names = list(dict.fromkeys(filter(None, map(row.get, ("application", "library", "device", "os")))))
        if not names:
            continue
        label = names[0] + (" (%s)" % ", ".join(names[1:]) if names[1:] else "")
        bad = bool(BAD.search(row.get("application") or ""))
        for column, kind in COLUMNS.items():
            for value in re.split(r"[\s,;]+", row.get(column) or ""):
                value = value.rpartition("=")[2]
                if VALUE.fullmatch(value):
                    found.setdefault((bad, kind), []).append((value, [label]))
    known, listed = {}, {}
    for (bad, kind), pairs in found.items():
        (listed if bad else known).update(entries(kind, pairs))
    return known, listed


def parse_abuse(lines):
    """-> (known, bad)"""
    rows = (row for row in csv.reader(line for line in lines if not line.startswith("#")) if len(row) > 3)
    return {}, entries("ja3", ((row[0].strip().lower(), [row[3]]) for row in rows if MD5.fullmatch(row[0].strip().lower())))


SOURCES = (
    ("foxio", "https://raw.githubusercontent.com/FoxIO-LLC/ja4/main/ja4plus-mapping.csv",
     "FoxIO License 1.1, non-commercial", parse_foxio),
    ("abuse.ch", "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv", "abuse.ch terms of use", parse_abuse),
)


def merged(text, source, found):
    """A list with the part that came from the source replaced; it stands first, so that later entries win."""
    begin, end = "# begin %s\n" % source, "# end %s\n" % source
    own = re.sub("(?ms)^%s.*?^%s" % (re.escape(begin), re.escape(end)), "", text)
    return (begin + as_lines(found) + end if found else "") + own


def store(folder, source, known, bad):
    os.makedirs(folder, exist_ok=True)
    for name, found in (("fp.txt", known), ("badfp.txt", bad)):
        path = os.path.join(folder, name)
        text = ""
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8-sig", errors="surrogateescape") as fh:
                text = fh.read()
        new = merged(text, source, found)
        if new != text:
            write(path, new)


def download(url):
    with urllib.request.urlopen(url, timeout=TIMEOUT) as answer:
        data = answer.read(SIZE_LIMIT + 1)
    if len(data) > SIZE_LIMIT:
        raise ValueError("too large")
    return data.decode("utf-8-sig", "replace").splitlines()


def main():
    folder = config_dir()
    for source, url, licence, _ in SOURCES:
        print("%s: %s (%s)" % (source, url, licence))
    print("The lists are for your own use.")
    failed = 0
    for source, url, _, parse in SOURCES:
        try:
            known, bad = parse(download(url))
            if not known and not bad:
                raise ValueError("no entries")
            store(folder, source, known, bad)
        except (OSError, ValueError, csv.Error) as exc:
            print("%s: failed, %s" % (source, exc))
            failed = 1
            continue
        print("%s: %d known, %d bad, in %s" % (source, len(known), len(bad), folder))
    return failed


if __name__ == "__main__":
    sys.exit(main())
