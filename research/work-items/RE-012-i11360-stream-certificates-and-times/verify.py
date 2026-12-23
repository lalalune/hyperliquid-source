#!/usr/bin/env python3
"""RE-012 #11360: long certificates and block times on a live stream, read and written by #115 code.

    python3 -B verify.py               # rerun everything and compare with the retained files
    python3 -B verify.py --self-test   # also require every byte patch to change the vectors
    python3 -B verify.py --write       # rewrite the retained files

Nothing here opens a socket or executes the node. The harness is that of
RE-012-i11360-live-connection-wire, which this file extends and pins by digest.
"""
import hashlib
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-012-i11360-live-connection-wire"
for name, digest in (("native.py", "2f23088e0250fd81dc743fc1d127d2d8ea3cf95e66e9caba7bf22b6c8ad2fa63"),
                     ("verify.py", "193189b26fd7839cc9cf128d01531519e95cc5ad42a05bfb2ff9707d4850d68c")):
    if hashlib.sha256((BASE / name).read_bytes()).hexdigest() != digest:
        raise SystemExit("harness changed: " + name)
sys.path.insert(0, str(BASE))
spec = importlib.util.spec_from_file_location("live_connection", BASE / "verify.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
N, X, v = V.N, V.X, V.v

QC_TREE, TC_TREE = 0x4CC7770, 0x4CDF3E0
ADDED = {
    # sort of 21 rows and more: quorum rows, timeout rows
    0x4F39140, 0x4FAB020, 0x4EC1A80, 0x4E62F90, 0x53FE830,
    0x4F3ADA0, 0x4FA2C00, 0x4E71D90, 0x4E68420, 0x541BA50,
    # map of 65 signers and more: collect, sort again, build the tree
    0x515D480, 0x5AD68F0, 0x4F3AB90, 0x4F57800, QC_TREE,
    0x5164930, 0x5AD35A0, 0x4F42F20, 0x4F8C880, TC_TREE,
    # its iteration by the sizing pass and the writer
    0x5201150, 0x58223D0, 0x51FFAA0, 0x5200810, 0x542C7D0, 0x51FFDE0,
    # text of the time error
    0x141E3A0, 0x1680500, 0x141E8F0, 0x141E7E0, 0x1689590, 0x167E9D0, 0x1686260, 0x1688A20,
}
N.REAL |= ADDED

CONTROLS = [
    ("nanoseconds_limit", 0x4ECE978, "81fdff933577", "81fdfe933577"),
    ("leap_second_polarity", 0x4ECE9A3, "0f93c2", "0f92c2"),
    ("time_budget", 0x4ECE8A5, "4883c108", "4883c109"),
    ("quorum_insertion", 0x53FEDF4, "7989", "7889"),
    ("timeout_merge", 0x541C3C4, "480f49d5", "480f48d5"),
]
HEADER, LIMIT = N.CERT.HEADER, V.STREAM_LIMIT
STRING_WRITE = 0x63F3D50  # <String as fmt::Write>, loaded at 0x141e4ad


class Native(N.Native):
    """Adds the text of a decode error with tag 17, and the table through which it is formatted."""

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        for slot in range(STRING_WRITE, STRING_WRITE + 48, 8):
            if slot in image.relative():
                self.m.memory.statics[slot] = image.relative()[slot]

    def error(self, at):
        if self.m.memory.read(at, 1) != 17:
            return super().error(at)
        _, text, size = struct.unpack("<3Q", self.m.memory.bytes_at(at + 8, 24))
        return "text:" + self.m.memory.bytes_at(text, size).decode()


V.N.Native = Native


# ---- inputs ---------------------------------------------------------------------------------------
def signer(i):
    """Distinct for i below 2**20, and in no useful order."""
    return struct.pack(">Q", (i * 0x9E3779B97F4A7C15) % (1 << 64)) + bytes(11) + bytes([i % 7])


def votes(order, timeout):
    """Every row has its own scalar and signature, so the row that wins is visible."""
    out = bytearray(v(len(order)))
    for row, who in enumerate(order):
        out += signer(who) + (v(row) if timeout else b"") + v(1000 + row) + bytes(7) + bytes([row % 251])
    return bytes(out)


def certificate(rows=b"\0"):
    return bytes((1, 2, 17, 4, 5)) + bytes(range(32)) + rows


def parent(kind, order):
    if kind == "qc":
        return b"\0" + certificate(votes(order, False))
    if kind == "tc":
        return b"\1\x13" + certificate() + votes(order, True) + b"\0"
    return b"\1\x13" + certificate() + b"\0\1" + certificate(votes(order, False))


def orders():
    by_key = lambda n: sorted(range(n), key=signer)
    for n in (4, 20, 21, 33, 64, 65, 66, 129):
        yield "%d" % n, list(range(n))
    yield "21-sorted", by_key(21)
    yield "21-reversed", by_key(21)[::-1]
    yield "66-reversed", by_key(66)[::-1]
    yield "21-same", [0] * 21
    yield "66-same", [0] * 66
    # 21 rows of 20 signers, then 64 and 65 signers left of more rows
    yield "21-keeps-20", list(range(20)) + [3]
    yield "70-keeps-64", list(range(64)) + [5, 9, 9, 63, 0, 5]
    yield "70-keeps-65", list(range(65)) + [5, 9, 9, 64, 0]
    yield "120-keeps-40", list(range(40)) + list(range(39, -1, -1)) + list(range(40))


def certificate_cases():
    for name, order in orders():
        for kind in ("qc", "tc"):
            yield "%s-%s" % (kind, name), order, b"\0" + HEADER + parent(kind, order) + b"\0\0"
    order = list(range(65))
    yield "optional-65", order, b"\0" + HEADER + parent("optional", order) + b"\0\0"
    proof = b"\1" + HEADER + parent("qc", [0]) + certificate(votes(order, False))
    yield "proof-65", order, b"\0" + HEADER + parent("qc", []) + proof + b"\0"


def zigzag(seconds):
    return v(seconds * 2 if seconds >= 0 else -seconds * 2 - 1)


FIRST, LAST = -8334601228800, 8210266876799  # first and last second that the calendar accepts
TIMES = [
    (0, 0), (0, 999_999_999), (0, 1_000_000_000), (58, 1_000_000_000), (59, 1_000_000_000), (59, 1_999_999_999),
    (59, 2_000_000_000), (59, (1 << 32) - 1), (60, 1_000_000_000), (-1, 1_000_000_000), (-2, 1_000_000_000),
    (-86400, 0), (-86401, 5), (1_703_333_333, 123_456_789), (68_169_599, 1_500_000_000),
    (FIRST, 0), (FIRST - 1, 0), (LAST, 1_999_999_999), (LAST + 1, 0),
    (185_480_451_504_000, 0), ((1 << 63) - 1, 0), (-(1 << 63), 1),
]


def time_cases():
    end = b"\0" + certificate() + b"\0\0"
    for seconds, nanos in TIMES:
        yield "time_%d_%d" % (seconds, nanos), b"\0" + HEADER[:-2] + zigzag(seconds) + v(nanos) + end, LIMIT
    inner = HEADER[:-2] + zigzag(1) + v(1_000_000_000)
    yield "proof-time", (b"\0" + HEADER + b"\0" + certificate() + b"\1" + inner + b"\0" + certificate()
                         + certificate() + b"\0"), LIMIT
    for name, text in (("seconds-missing", ""), ("seconds-short", "fc0102"), ("seconds-u128", "fe"),
                       ("seconds-reserved", "ff"), ("nanos-missing", "02"), ("nanos-u64", "02fd"),
                       ("nanos-short", "02fc0102"), ("wide", "fd0200000000000000fb0300")):
        tail = end if name == "wide" else b""
        yield name, b"\0" + HEADER[:-2] + bytes.fromhex(text) + tail, LIMIT
    whole = b"\0" + HEADER[:-2] + zigzag(1) + v(2) + end
    for limit in (68, 69, 88, 89, 96, 97, 104, 105, 108, 109, 112, 113):
        yield "limit-%d" % limit, whole, limit


# ---- observations ---------------------------------------------------------------------------------
def observe(image, case, body, limit, patches):
    try:
        row, seen = V.observe(image, "stream", N.STREAM_READ, N.STREAM_WRITE, body, limit, patches)
    except X.Halt as error:
        if patches is None:
            raise
        row, seen = ("halt", str(error)), set()
    if row[-1] == body.hex():
        row = (*row[:-1], "=")
    return "\t".join(map(str, ("stream", case, body.hex(), limit, *row))), seen


def vectors(image, patches=None):
    rows, maps, seen = [], [], set()
    for case, order, body in certificate_cases():
        row, visited = observe(image, case, body, LIMIT, patches)
        rows.append(row)
        seen |= visited
        kept = len(set(order))
        tree = bool({QC_TREE, TC_TREE} & visited)
        if patches is None and tree != (kept > 64):
            raise X.EvidenceError("%s: tree %s for %d signers" % (case, tree, kept))
        maps.append("%s\t%d\t%d\t%s" % (case, len(order), kept, "tree" if tree else "array"))
    for case, body, limit in time_cases():
        row, visited = observe(image, case, body, limit, patches)
        rows.append(row)
        seen |= visited
    return rows, maps, seen


def model(rows):
    """What each accepted certificate row must become: one row per signer, the last one, in key order."""
    seen = {row.split("\t")[1]: row.split("\t") for row in rows}
    for case, order, body in certificate_cases():
        last = {who: row for row, who in enumerate(order)}
        kept = sorted(last, key=signer)

        def written(timeout):
            return v(len(kept)) + b"".join(
                signer(who) + (v(last[who]) if timeout else b"") + v(1000 + last[who]) + bytes(7)
                + bytes([last[who] % 251]) for who in kept)
        timeout = case.startswith("tc")
        expected = body.replace(votes(order, timeout), written(timeout))
        result = seen[case][-1]
        if (body.hex() if result == "=" else result) != expected.hex():
            raise X.EvidenceError("%s: not the last row of each signer in key order" % case)


def controls(image, rows):
    out = []
    for name, va, old, new in CONTROLS:
        old, new = bytes.fromhex(old), bytes.fromhex(new)
        at = image.offset(va)
        if image.blob[at:at + len(old)] != old:
            raise X.EvidenceError("%s: %s" % (name, image.blob[at:at + len(old)].hex()))
        changed, _, _ = vectors(image, {va + i: b for i, b in enumerate(new)})
        cases = [a.split("\t")[1] for a, b in zip(rows, changed) if a != b]
        if not cases:
            raise X.EvidenceError("%s changed nothing" % name)
        out.append({"name": name, "va": "%#x" % va, "old": old.hex(), "new": new.hex(),
                    "changed": len(cases), "cases": len(rows), "first": cases[:3]})
    return out


def main():
    image = X.load_image()
    rows, maps, seen = vectors(image)
    model(rows)
    missing = [va for va in ADDED if va not in seen]
    if missing:
        raise X.EvidenceError("not run: " + ", ".join(map(hex, sorted(missing))))
    files = {
        "vectors.tsv": ["message\tcase\tinput\tlimit\tcharged\tleft\tresult\tencoded"] + rows,
        "maps.tsv": ["case\trows\tsigners\tstored_as"] + maps,
        "fdes.tsv": ["start\tend\tsha256\texecuted"] + ["%#x\t%#x\t%s\t%d" % (
            start, end, digest, sum(start <= pc < end for pc in seen))
            for start, end, digest in N.fde_rows(image, ADDED | {0x4ECE880})],
    }
    write = "--write" in sys.argv
    if write or "--self-test" in sys.argv:
        files["controls.json"] = [json.dumps(controls(image, rows), indent=1)]
    for name, lines in files.items():
        text = "\n".join(lines) + "\n"
        if write:
            (HERE / name).write_text(text)
        elif (HERE / name).read_text() != text:
            raise SystemExit("drift in " + name)
    good = [row for row in rows if not row.endswith("\t-")]
    print(X.SHA256)
    print("inputs=%d written_back=%d rewritten=%d certificates=%d trees=%d functions=%d%s" % (
        len(rows), len(good), sum(not row.endswith("\t=") for row in good), len(maps),
        sum(row.endswith("tree") for row in maps), len(ADDED),
        " controls=%d" % len(CONTROLS) if "controls.json" in files else ""))


if __name__ == "__main__":
    main()
