#!/usr/bin/env python3
"""Check the node #115 bytes behind the README and re-derive writers.tsv.

Static: the target is only read (tools/x86_115.py decodes instructions); it is
never executed.

1. Anchors: the multiSig reader 0x4d90ee0 and the replay admission 0x54848e0
   use Locus `ust` (entries +0x968/+0x970/+0x978, index table +0x980, hasher
   keys +0x9a0/+0x9a8), and the spot transfer 0x54e6250 inserts into the same
   map. Every anchor byte that matters is flipped once: each flip must break
   exactly one anchor.
2. Census: every `mov rdi, [R + 0x9a0]; mov rsi, [R + 0x9a8]` pair (the ust
   hasher keys; +0x1510/+0x1518 in the copies whose base is 0xb70 lower) and
   the first four direct call targets after it, within 64 instructions. A row
   whose calls include one of the inserting helpers is a writer. The rows must
   equal writers.tsv (or --write regenerates it).
"""
import bisect
import hashlib
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CALLS = {
    0x54E6417: (0x4EF4560, "transfer: hash of the recipient with the ust hasher keys"),
    0x54E6459: (0x4EFF000, "transfer: probe of the ust index table"),
    0x54E649D: (0x582C250, "transfer: find or insert the recipient's ust row"),
    0x5484D1E: (0x4EF4560, "admission: hash of the account"),
    0x5484D74: (0x4EFF000, "admission: probe"),
    0x5484ECA: (0x582C250, "admission: find or insert the account's row (not expired)"),
    0x5485068: (0x582C250, "admission: the same for an expired action"),
}
CODE = {
    0x4D9112B: ("488b8178090000", "multiSig 0x4d90ee0: count of ust rows (+0x978)"),
    0x5484961: ("488b9878090000", "admission: count of ust rows (+0x978) ..."),
    0x5484B5C: ("66b83600", "... an account with no row, not in +0x1078 and not known to 0x3c3d240 gets 0x36"),
    0x5484BE6: ("0fb7442430", "admission: the nonce status ..."),
    0x5484BF6: ("498dae68090000", "... 0x1a2: the ust map (+0x968)"),
    0x5484D08: ("498bbea0090000", "hasher key 0 (+0x9a0)"),
    0x5484D0F: ("498bb6a8090000", "hasher key 1 (+0x9a8)"),
    0x5484CF4: ("b905000000", "an expired action charges five times its weight ..."),
    0x548506D: ("4c036008", "... to row value +0x08 ..."),
    0x5485093: ("48894830", "... stores the block time at value +0x30 ..."),
    0x5485097: ("66b8d000", "... and is refused with 0xd0"),
    0x5484ECF: ("48036808", "otherwise its weight is added to value +0x08 ..."),
    0x5484EE6: ("498d5660", "... and the block time (Locus +0x60) ..."),
    0x5484EF3: ("48894830", "... stored at value +0x30"),
    0x54E63FF: ("4d8da668090000", "transfer 0x54e6250: the ust map (+0x968)"),
    0x54E6406: ("498bbea0090000", "transfer: hasher key 0"),
    0x54E640D: ("498bb6a8090000", "transfer: hasher key 1"),
    0x54E6447: ("4981c680090000", "transfer: the index table (+0x980)"),
    0x54E64B9: ("4c8b7310", "transfer: value +0x10 ..."),
    0x54E64C5: ("48894310", "... gains the valued amount / 10,000"),
}
INSERTS = {0x582C250: "or_default", 0x26F6BD0: "insert", 0x2B6E540: "or_default"}
# lookups after the hash: index probe, the second codegen copy, the multiSig reader's
LOOKUPS = {0x4EFF000, 0x26FE6D0, 0x3ED26E0}
KEYS = {(0x9A0, 0x9A8): 0x968, (0x1510, 0x1518): 0x14D8}


def check(data, at):
    bad = []
    for address, (target, what) in CALLS.items():
        o = at(address)
        if data[o] != 0xE8 or address + 5 + struct.unpack_from("<i", data, o + 1)[0] != target:
            bad.append("%#x %s" % (address, what))
    for address, (want, what) in CODE.items():
        want = bytes.fromhex(want)
        if bytes(data[at(address):][:len(want)]) != want:
            bad.append("%#x %s" % (address, what))
    return bad


def census(image):
    """Per function holding a hasher-key pair: map displacement, pair count, the helpers it calls
    directly (from a linear decode of its FDE, or a scan for call rel32 if the decoder stops)."""
    blob = image.blob
    text = image.named[".text"]
    lo, hi = text["offset"], text["offset"] + text["size"]
    base = text["address"] - text["offset"]
    pairs = {}
    for (k0, k1), disp in KEYS.items():
        needle = struct.pack("<I", k0)
        p = blob.find(needle, lo, hi)
        while p >= 0:
            # REX.W(+B) 8b, ModRM mod=10 reg=rdi rm=base (no SIB), disp32; then rsi from the same base
            start = p - 3
            rex, op, modrm = blob[start], blob[start + 1], blob[start + 2]
            if rex in (0x48, 0x49) and op == 0x8B and modrm >> 3 == 0b10111 and modrm & 7 != 4:
                want = bytes([rex, 0x8B, 0xB0 | (modrm & 7)]) + struct.pack("<I", k1)
                if blob[start + 7:start + 14] == want:
                    f, _ = image.fde(start + base)
                    pairs.setdefault((f, disp), []).append(start + base)
            p = blob.find(needle, p + 1, hi)
    rows = []
    for (f, disp), sites in sorted(pairs.items()):
        _, end = image.fde(f)
        try:
            calls = {r.target for r in x86_115.decode_range(image, f, end) if r.op == "call"}
            method = "decode"
        except x86_115.EvidenceError:
            o = image.offset(f)
            calls = {f + k + 5 + struct.unpack_from("<i", blob, o + k + 1)[0]
                     for k in range(end - f - 4) if blob[o + k] == 0xE8}
            method = "scan"
        helpers = tuple(sorted(c for c in calls if c in INSERTS or c in LOOKUPS))
        rows.append((f, disp, len(sites), helpers, method))
    return rows


def render(rows):
    out = ["function\tmap\tpairs\twrites\thelpers\tmethod"]
    for f, disp, n, helpers, method in rows:
        writes = ",".join(INSERTS[c] + "@%#x" % c for c in helpers if c in INSERTS) or "-"
        out.append("%#x\t+%#x\t%d\t%s\t%s\t%s" % (f, disp, n, writes, ",".join("%#x" % c for c in helpers), method))
    return "\n".join(out) + "\n"


def main():
    image = x86_115.load_image()
    data = image.blob
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    at = image.offset
    if bad := check(data, at):
        sys.exit("\n".join(bad))
    offsets = [at(a) + 4 for a in CALLS] + [at(a) + len(w) // 2 - 1 for a, (w, _) in CODE.items()]
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed, at)) != 1:
            sys.exit("a flip at %#x is not caught exactly once" % offset)
        changed[offset] ^= 1
    rows = census(image)
    text = render(rows)
    path = HERE / "writers.tsv"
    if "--write" in sys.argv:
        path.write_text(text, encoding="utf-8")
    elif path.read_text(encoding="utf-8") != text:
        sys.exit("writers.tsv differs from the census")
    writers = [r for r in rows if any(c in INSERTS for c in r[3])]
    by = {}
    for r in writers:
        for c in r[3]:
            if c in INSERTS:
                by[c] = by.get(c, 0) + 1
    print("anchors %d match; %d flips each caught once" % (len(CALLS) + len(CODE), len(offsets)))
    print("functions with ust hasher-key pairs %d (%d pairs); calling an inserting helper %d (%s); scanned %d" % (
        len(rows), sum(r[2] for r in rows), len(writers),
        ", ".join("%#x %d" % kv for kv in sorted(by.items())), sum(r[4] == "scan" for r in rows)))
    print("map +0x968 %d, +0x14d8 %d" % (sum(r[1] == 0x968 for r in rows), sum(r[1] == 0x14D8 for r in rows)))


if __name__ == "__main__":
    main()
