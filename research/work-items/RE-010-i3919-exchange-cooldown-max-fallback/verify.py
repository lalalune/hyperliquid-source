"""Check the node 115 cooldown (0x2c59360) and NaiveDateTime::MAX fallback observations."""
import argparse
import bisect
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x

COOL, COOL_SIZE = 0x2c59360, 273
MAX_VA = 0x4679d0
MAX_WORDS = (0x7fffd6de, 86399, 999_999_999)
SLOTS = {0x64e0f78: 0x162a9a0, 0x64e0aa0: 0x16290d0}
CALLS = {0x2c5939c: 0x64e0f78, 0x2c59407: 0x64e0aa0}
LEAS = {0x2c59430: MAX_VA, 0x2c59437: MAX_VA + 8, 0x2c5943e: MAX_VA + 4}
LEA = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")


def require(ok, what):
    if not ok:
        raise ValueError(what)


def lea_sites(image):
    blob = image.blob
    phoff = struct.unpack_from("<Q", blob, 32)[0]
    phn = struct.unpack_from("<H", blob, 56)[0]
    hits = []
    for i in range(phn):
        kind, flags, off, va, _, size, _, _ = struct.unpack_from("<IIQQQQQQ", blob, phoff + 56 * i)
        if kind != 1 or not flags & 1:
            continue
        for m in LEA.finditer(blob, off, off + size):
            at = va + m.start() - off
            dest = at + 7 + struct.unpack_from("<i", blob, m.start() + 3)[0]
            if MAX_VA <= dest < MAX_VA + 12:
                hits.append((at, dest))
    return hits


def fde_starts():
    rows = [l.split("\t") for l in (ROOT / "work/index/node-115-fde.tsv").read_text().splitlines()[1:] if l]
    return [int(r[0], 16) for r in rows]


def check(image):
    _, end = image.exact_fde(COOL)
    require(end - COOL == COOL_SIZE, "cooldown FDE extent")
    body = image.blob[image.offset(COOL):image.offset(COOL) + COOL_SIZE]
    require(body.find(bytes.fromhex("ba8042f100")) == 0x32, "183-day seconds immediate")
    for call, slot in CALLS.items():
        p = image.offset(call)
        require(image.blob[p:p + 2] == b"\xff\x15", "indirect call")
        require(call + 6 + struct.unpack_from("<i", image.blob, p + 2)[0] == slot, "GOT slot")
    rel = image.relative()
    for slot, callee in SLOTS.items():
        require(rel[slot] == callee, "R_X86_64_RELATIVE addend")
    for at, dest in LEAS.items():
        p = image.offset(at)
        require(at + 7 + struct.unpack_from("<i", image.blob, p + 3)[0] == dest, "fallback lea")
    p = image.offset(MAX_VA)
    require(struct.unpack_from("<iII", image.blob, p) == MAX_WORDS, "NaiveDateTime::MAX words")
    p = image.offset(0x2c59428)
    require(image.blob[p:p + 8] == bytes.fromhex("c744240800000000"), "None niche store")
    sites = lea_sites(image)
    starts = fde_starts()
    fdes = sorted({starts[bisect.bisect_right(starts, at) - 1] for at, _ in sites})
    triplets = sorted({at for at, dest in sites if dest == MAX_VA})
    return dict(cooldown=dict(start=hex(COOL), end=hex(end), size=COOL_SIZE,
                              got_calls={hex(k): hex(SLOTS[v]) for k, v in CALLS.items()},
                              fallback=hex(MAX_VA), words=list(MAX_WORDS)),
                lea_sites=len(sites), date_field_sites=len(triplets), fdes=len(fdes),
                fde_sample=[hex(a) for a in fdes[:12]])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    image = x.load_image()
    result = check(image)
    want = json.loads((HERE / "observations.json").read_text())
    require(result == want, "observations drifted")
    if args.self_test:
        bad = bytearray(image.blob)
        bad[image.offset(MAX_VA)] ^= 1
        try:
            check(x.Image(bytes(bad)))
        except ValueError as e:
            require(str(e) == "NaiveDateTime::MAX words", "corruption control")
        else:
            raise ValueError("corruption control missed")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
