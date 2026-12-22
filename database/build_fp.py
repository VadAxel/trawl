"""Write database/fp.txt, the labels of known software, from the two Salesforce lists.

    python database/build_fp.py osx-nix-ja3.csv hassh_fingerprints.csv

The JA3 list has lines of a hash and the applications; the HASSH list is a table with a header.
"""

import csv
import os
import re
import shutil
import sys

HEADER = """\
# known fingerprints: one per line, its kind and value, then the label
# ja3: https://github.com/salesforce/ja3 (BSD 3-Clause, Copyright (c) 2017 Salesforce.com, Inc.), LICENSE-salesforce-ja3.txt
# hassh: https://github.com/salesforce/hassh (BSD 3-Clause, Copyright (c) 2018 Salesforce.com, Inc.), LICENSE-salesforce-hassh.txt
# written by build_fp.py; your own entries go in ~/.config/trawl/fp.txt
"""
MD5 = re.compile(r"[0-9a-f]{32}")
LABEL_LENGTH = 100


def tidy(text):
    """A label on one line, without what the format gives a meaning."""
    return " ".join("".join(c if c.isprintable() else " " for c in text.replace("#", " ")).split())


def joined(labels):
    """Distinct labels in one, as many as fit and the number of the rest."""
    labels = list(dict.fromkeys(filter(None, map(tidy, labels))))
    if not labels:
        return ""
    kept = [labels[0][:LABEL_LENGTH]]
    for label in labels[1:]:
        if len(", ".join(kept + [label])) > LABEL_LENGTH:
            break
        kept.append(label)
    rest = len(labels) - len(kept)
    return ", ".join(kept) + (" +%d" % rest if rest else "")


def entries(kind, pairs):
    """Pairs of a value and its labels, a value once.  -> {kind:value: label}"""
    found = {}
    for value, labels in pairs:
        found.setdefault("%s:%s" % (kind, value), []).extend(labels)
    named = ((key, joined(labels)) for key, labels in found.items())
    return {key: label for key, label in named if label}


def parse_ja3(lines):
    rows = ((row[0].strip().lower(), row[1]) for row in csv.reader(lines) if len(row) > 1)
    return entries("ja3", ((value, names.split(",")) for value, names in rows if MD5.fullmatch(value)))


def version(text):
    """The version of the software in the version of its package."""
    return re.sub(r"_(?=p\d)", "", text.split(":", 1)[-1].split("-", 1)[0])


def parse_hassh(lines):
    pairs = []
    for row in csv.DictReader(lines):
        image, tag, client, package, value = (
            (row.get(name) or "").strip() for name in ("image", "imageVersion", "sshClient", "sshClientVersion", "hassh"))
        if MD5.fullmatch(value.lower()) and client:
            name = ("%s %s" % (client, version(package))).strip()
            system = ("%s %s" % (image, tag)).strip()
            pairs.append((value.lower(), ["%s (%s)" % (name, system) if system else name]))
    return entries("hassh", pairs)


def as_lines(found):
    return "".join("%s %s\n" % (key, found[key]) for key in sorted(found))


def write(path, text):
    """Replace a file in one step."""
    path = os.path.realpath(path)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", errors="surrogateescape") as fh:
        fh.write(text)
    if os.path.exists(path):
        shutil.copymode(path, tmp)
    os.replace(tmp, path)


def read(path, parse):
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
        return parse(fh)


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip())
        return 2
    ja3, hassh = read(argv[1], parse_ja3), read(argv[2], parse_hassh)
    if not ja3 or not hassh:
        print("No entries in %s." % (argv[2] if ja3 else argv[1]))
        return 1
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fp.txt")
    write(path, HEADER + as_lines(ja3) + as_lines(hassh))
    print("%s: %d ja3, %d hassh." % (path, len(ja3), len(hassh)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
