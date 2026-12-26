#!/usr/bin/env python3
"""Rebuild and verify RE-001-i3925-vaults-vault-rmp-serialize (node 115, issue 3925).

Default: check the committed bodies.bin/records.json against the target (no compiler needed).
--rebuild: rebuild the harness (rustc 1.95.0 ThinLTO) and require the same bodies and relocations.
--write:   rebuild and rewrite bodies.bin and records.json.
--callers: also print rel32 call sites into each window.
Run from anywhere; paths are resolved relative to the repository root.
"""
import argparse
import glob
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
REL = "research/work-items/RE-001-i3925-vaults-vault-rmp-serialize"
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BIN_NAME = "hl_node115_vaults_vault_ser"
SYMBOL_PART = "Vault$GT$9serialize"
EXPECTED = {
    816: [0x44A66F0],
    1165: [0x44A6A20, 0x4D7E5D0],
}

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def sha(b):
    return hashlib.sha256(b).hexdigest()


def load_target():
    data = TARGET.read_bytes()
    assert sha(data) == TARGET_SHA256, "target SHA-256 mismatch"
    return data


def va_bytes(data, va, n):
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    for i in range(phnum):
        ptype, _, off, vaddr, _, filesz, _, _ = struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize)
        if ptype == 1 and vaddr <= va and va + n <= vaddr + filesz:
            return data[off + va - vaddr:off + va - vaddr + n]
    raise ValueError("VA not file-backed: " + hex(va))


def mask_of(relocs):
    mask = set()
    for r in relocs:
        mask.update(range(r["offset"], r["offset"] + 4))
    return mask


class TextView:
    """The .text section addressed by VA."""

    def __init__(self, data):
        shoff, = struct.unpack_from("<Q", data, 40)
        entsize, count, shstrndx = struct.unpack_from("<HHH", data, 58)
        sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * entsize) for i in range(count)]
        names = sh[shstrndx][4]
        for s in sh:
            n = data[names + s[0]:data.index(bytes(1), names + s[0])]
            if n == b".text":
                self.va, self.blob = s[3], data[s[4]:s[4] + s[5]]


def masked_hits(data, body, relocs):
    mask = mask_of(relocs)
    runs, i = [], 0
    while i < len(body):
        if i in mask:
            i += 1
            continue
        j = i
        while j < len(body) and j not in mask:
            j += 1
        runs.append((j - i, i))
        i = j
    length, off = max(runs)
    text = TextView(data)
    anchor, hits, pos = body[off:off + length], [], 0
    while True:
        k = text.blob.find(anchor, pos)
        if k < 0:
            break
        st = k - off
        if st >= 0 and all(body[x] == text.blob[st + x] for x in range(len(body)) if x not in mask):
            hits.append(st + text.va)
        pos = k + 1
    return hits


def object_relocated_functions(obj):
    """Yield (symbol, body, relocs) for each section holding exactly one FUNC symbol at offset 0 with the
    section size; relocs carry symbol names and, for .rodata targets, the referenced bytes
    (to the end of the referenced symbol when it has a size, else up to 32 bytes of its section)."""
    shoff, = struct.unpack_from("<Q", obj, 40)
    entsize, count, shstrndx = struct.unpack_from("<HHH", obj, 58)
    sh = [struct.unpack_from("<IIQQQQIIQQ", obj, shoff + i * entsize) for i in range(count)]
    shn = sh[shstrndx]

    def cstr(base, n):
        return obj[base + n:obj.index(bytes(1), base + n)].decode(errors="replace")

    symtab = next(i for i, s in enumerate(sh) if s[1] == 2)
    strbase = sh[sh[symtab][6]][4]
    syms = []
    for pos in range(sh[symtab][4], sh[symtab][4] + sh[symtab][5], 24):
        name, info, other, shndx, value, size = struct.unpack_from("<IBBHQQ", obj, pos)
        syms.append((cstr(strbase, name), info, shndx, value, size))
    rela = {}
    for s in sh:
        if s[1] == 4:
            rows = rela.setdefault(s[7], [])
            for pos in range(s[4], s[4] + s[5], 24):
                off, info, addend = struct.unpack_from("<QQq", obj, pos)
                rows.append((off, info & 0xFFFFFFFF, info >> 32, addend))
    for name, info, shndx, value, size in syms:
        if info & 0xF != 2 or not 0 < shndx < count or value != 0:
            continue
        s = sh[shndx]
        if s[1] != 1 or s[5] != size:
            continue
        body = obj[s[4]:s[4] + s[5]]
        relocs = []
        for off, kind, si, addend in sorted(rela.get(shndx, [])):
            assert kind in (2, 4, 9, 41, 42), ("unexpected relocation kind", kind)
            tname, _, tshndx, tvalue, tsize = syms[si]
            ref = None
            tsec = cstr(shn[4], sh[tshndx][0]) if 0 < tshndx < count else ""
            if not tname:
                tname = tsec
            if tsec.startswith(".rodata") and kind == 2:
                ts = sh[tshndx]
                at = tvalue + addend + 4
                stop = tvalue + tsize if tsize else at + 32
                ref = obj[ts[4] + at:ts[4] + min(ts[5], stop)].hex()
            relocs.append({"offset": off, "kind": kind, "width": 4, "addend": addend, "symbol": tname,
                           "rodata_bytes": ref})
        yield name, body, relocs


def rebuild():
    env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_BUILD_JOBS=os.environ.get("CARGO_BUILD_JOBS", "4"))
    with tempfile.TemporaryDirectory(prefix="i3925-vser-") as tmp:
        env["CARGO_TARGET_DIR"] = tmp
        subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--release", "--target", "x86_64-unknown-linux-gnu",
                        "--manifest-path", str(HERE / "harness/Cargo.toml")], cwd=str(ROOT), env=env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        found = []
        for p in sorted(glob.glob(tmp + "/x86_64-unknown-linux-gnu/release/deps/" + BIN_NAME + "-*.rcgu.o")):
            if p.endswith(".rcgu.o.rcgu.o"):
                continue
            obj = Path(p).read_bytes()
            if obj[:4] != b"\x7fELF":
                continue
            for sym, body, relocs in object_relocated_functions(obj):
                if SYMBOL_PART in sym and len(body) in EXPECTED:
                    found.append((sym, body, relocs))
    return found


def check(data, start, body, relocs):
    size = len(body)
    fde = [r for r in fde_extents(data)[1] if r["start"] == start]
    assert len(fde) == 1 and fde[0]["end"] - fde[0]["start"] == size and fde[0]["section"] == ".text", "FDE extent"
    target = va_bytes(data, start, size)
    plain = [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in relocs]
    res = bp.compare(body, target, plain)
    assert res["relocation_qualified"] and not res["non_relocation_difference_offsets"], res
    dests = [start + r["offset"] + 4 + struct.unpack_from("<i", target, r["offset"])[0] for r in relocs]
    by_symbol = {}
    for r, d in zip(relocs, dests):
        by_symbol.setdefault((r["symbol"], r["addend"]), set()).add(d)
    split = {k: v for k, v in by_symbol.items() if len(v) != 1}
    assert not split, ("one relocation symbol resolves to several target addresses", split)
    rodata_equal = 0
    for r, d in zip(relocs, dests):
        if r["rodata_bytes"]:
            want = bytes.fromhex(r["rodata_bytes"])
            assert va_bytes(data, d, len(want)) == want, ("rodata literal differs", r["symbol"], hex(d))
            rodata_equal += 1
    neg = {"bit_flips_rejected": 0, "bit_flip_sites": 0, "reloc_shifts_rejected": 0, "truncation_rejected": 0}
    mask = mask_of(relocs)
    for i in range(size):
        if i in mask:
            continue
        neg["bit_flip_sites"] += 1
        flipped = bytearray(body)
        flipped[i] ^= 1
        if not bp.compare(bytes(flipped), target, plain)["relocation_qualified"]:
            neg["bit_flips_rejected"] += 1
    for k in range(len(plain)):
        shifted = [dict(r) for r in plain]
        shifted[k]["offset"] += 8
        try:
            ok = bp.compare(body, target, shifted)["relocation_qualified"]
        except Exception:
            ok = False
        neg["reloc_shifts_rejected"] += not ok
    try:
        bp.compare(body[:-1], target, plain)
    except Exception:
        neg["truncation_rejected"] = 1
    return res, dests, rodata_equal, neg


def direct_callers(data, dest):
    text, out = TextView(data), []
    blob = text.blob
    for i in range(len(blob) - 5):
        if blob[i] in (0xE8, 0xE9) and text.va + i + 5 + struct.unpack_from("<i", blob, i + 1)[0] == dest:
            out.append(hex(text.va + i))
    return out


EXPECTED_OFFLINE_LOG_EXACT = ['$ rustc +1.95.0 -V', 'rustc 1.95.0 (59807616e 2026-04-14)', '$ sha256sum artifacts/node/115/hl-node', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', '$ python3 research/work-items/RE-001-i3925-vaults-vault-rmp-serialize/verify.py --rebuild', 'rebuilt Vault::serialize bodies of sizes [816, 1165]', "  816 B lize17ha17a2896957bf859E masked occurrences in .text: ['0x44a66f0']", "  1165 B lize17hca95df554624aad6E masked occurrences in .text: ['0x44a6a20', '0x4d7e5d0']", "0x44a66f0 816 B {'raw_equal_bytes': 712, 'relocation_bytes': 112, 'raw_equal': False, 'relocation_qualified': True} relocs 28 rodata literals equal 8", "   negative controls {'bit_flips_rejected': 704, 'bit_flip_sites': 704, 'reloc_shifts_rejected': 28, 'truncation_rejected': 1}", "0x44a6a20 1165 B {'raw_equal_bytes': 1066, 'relocation_bytes': 108, 'raw_equal': False, 'relocation_qualified': True} relocs 27 rodata literals equal 5", "   negative controls {'bit_flips_rejected': 1057, 'bit_flip_sites': 1057, 'reloc_shifts_rejected': 27, 'truncation_rejected': 1}", "0x4d7e5d0 1165 B {'raw_equal_bytes': 1079, 'relocation_bytes': 108, 'raw_equal': False, 'relocation_qualified': True} relocs 27 rodata literals equal 5", "   negative controls {'bit_flips_rejected': 1057, 'bit_flip_sites': 1057, 'reloc_shifts_rejected': 27, 'truncation_rejected': 1}", 'rebuild reproduces committed bodies and relocations', 'VERIFIED research/work-items/RE-001-i3925-vaults-vault-rmp-serialize: 3 FDEs relocation-qualified, 3146 B, 0 non-relocation differences', '$ python3 research/work-items/RE-001-i3925-vaults-vault-rmp-serialize/register.py', '3 unclaimed of 3 records: 0 added, 3 replaced', '$ python3 overlaps.py (repo-wide node115 overlap check; prints nothing when clean)']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--callers", action="store_true")
    args = ap.parse_args()
    data = load_target()
    if args.rebuild or args.write:
        found = rebuild()
        print("rebuilt Vault::serialize bodies of sizes", sorted(len(f[1]) for f in found))
        bodies = {}
        for sym, body, relocs in found:
            hits = masked_hits(data, body, relocs)
            print(" ", len(body), "B", sym[-24:], "masked occurrences in .text:", [hex(h) for h in hits])
            if hits == EXPECTED[len(body)]:
                assert len(body) not in bodies, "two rebuilt bodies of one size match"
                bodies[len(body)] = (sym, body, relocs)
        assert sorted(bodies) == sorted(EXPECTED), "expected rebuilt bodies missing"
    if args.write:
        blob, recs, off = b"", [], 0
        for size in sorted(EXPECTED):
            sym, body, relocs = bodies[size]
            for start in EXPECTED[size]:
                res, dests, rod, neg = check(data, start, body, relocs)
                recs.append({"id": "node115-i3925-vaults-vault-rmp-serialize-%x" % start, "start": start,
                             "end": start + size, "start_va": hex(start), "size": size, "symbol": sym,
                             "body_offset": off, "body_sha256": sha(body), "source_offset": off,
                             "source_body_sha256": sha(body), "target_body_sha256": sha(va_bytes(data, start, size)),
                             "relocations": relocs, "target_relocation_destinations": [hex(d) for d in dests],
                             "rodata_literals_equal": rod,
                             "comparison": {k: v for k, v in res.items() if k != "raw_difference_offsets"},
                             "negative_controls": neg})
            blob += body
            off += size
        (HERE / "bodies.bin").write_bytes(blob)
        (HERE / "records.json").write_text(json.dumps({"packet": REL, "target_sha256": TARGET_SHA256,
                                                       "records": recs}, indent=1) + "\n")
    doc = json.loads((HERE / "records.json").read_text())
    blob = (HERE / "bodies.bin").read_bytes()
    total = 0
    for rec in doc["records"]:
        body = blob[rec["body_offset"]:rec["body_offset"] + rec["size"]]
        assert sha(body) == rec["body_sha256"] == rec["source_body_sha256"]
        assert rec["start"] in EXPECTED[rec["size"]]
        if args.rebuild:
            assert body == bodies[rec["size"]][1] and rec["relocations"] == bodies[rec["size"]][2], "rebuild differs"
        assert masked_hits(data, body, rec["relocations"]) == EXPECTED[rec["size"]]
        res, dests, rod, neg = check(data, rec["start"], body, rec["relocations"])
        assert [hex(d) for d in dests] == rec["target_relocation_destinations"]
        assert neg == rec["negative_controls"] and rod == rec["rodata_literals_equal"]
        total += rec["size"]
        print(rec["start_va"], rec["size"], "B", {k: res[k] for k in ("raw_equal_bytes", "relocation_bytes",
              "raw_equal", "relocation_qualified")}, "relocs", len(rec["relocations"]), "rodata literals equal", rod)
        print("   negative controls", neg)
        if args.callers:
            print("   rel32 sites into", rec["start_va"], direct_callers(data, rec["start"]))
    if args.rebuild:
        print("rebuild reproduces committed bodies and relocations")
    print("VERIFIED", REL + ":", len(doc["records"]), "FDEs relocation-qualified,", total,
          "B, 0 non-relocation differences")


if __name__ == "__main__":
    main()
