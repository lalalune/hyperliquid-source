"""RE-006 node #115: relocation-consistent compiled-byte matches for BTreeMap mutation helpers.

Compiles main.rs (insert, pop, split_off, append, retain, range, iter, into_iter, drop) with rustc
1.95.0 ThinLTO, takes every outlined alloc::collections::btree function of at least 64 bytes
other than search_tree and other than windows already claimed by the two sibling packets
(search and helper), deduplicates identical compiled bodies, and finds every node #115 FDE window
with the same pc_range whose bytes equal the compiled body outside relocation fields.

A masked match is accepted only when it is relocation-consistent: for every relocation the
target value S = disp + P - A recovered from the node #115 bytes is identical for all uses of
the same compiled symbol inside the window, Twin windows of one compiled
body may resolve to different callee or data copies, one per codegen unit, and are counted.
"""
import argparse
import collections
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "research" / "work-items" / "RE-006-node115-btree-search-byte-matches"))
import verify as base  # noqa: E402

SOURCE = HERE / "main.rs"
RECORDS = HERE / "records.json"
MIN_SIZE = 64
PCREL = [2, 4, 9, 41, 42]
SIBLINGS = ["RE-006-node115-btree-search-byte-matches", "RE-006-node115-btree-helper-byte-matches"]


def fde_table(binary, secs):
    read = base.va_reader(binary, secs)
    h = [s for s in secs if s[1] == ".eh_frame_hdr"][0][3]
    count, = struct.unpack("<I", read(h + 8, 4))
    tab = read(h + 12, 8 * count)
    by_size = collections.defaultdict(list)
    for k in range(count):
        loc, fde = struct.unpack_from("<ii", tab, 8 * k)
        rng, = struct.unpack("<I", read(fde + h + 12, 4))
        by_size[rng].append(loc + h)
    return by_size


def compiled_helpers():
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    out = {}
    seen = set()
    with tempfile.TemporaryDirectory(prefix="re006-btree-mutation-") as tmp:
        tmp_p = Path(tmp)
        subprocess.run(["rustc", *base.FLAGS, "-o", str(tmp_p / "btree_search"), str(SOURCE)],
                       cwd=tmp, check=True, capture_output=True)
        for obj_path in sorted(tmp_p.glob("btree_search.btree_search.*rcgu.o")):
            obj = obj_path.read_bytes()
            secs = base.sections(obj)
            symtab = [s for s in secs if s[2] == 2][0]
            stroff = secs[symtab[6]][4]
            syms = []
            for o in range(symtab[4], symtab[4] + symtab[5], 24):
                nm, info, _oth, shndx, _val, _sz = struct.unpack_from("<IBBHQQ", obj, o)
                name = obj[stroff + nm: obj.index(b"\0", stroff + nm)].decode()
                if info % 16 == 3 and shndx != 0 and shndx < len(secs):
                    name = secs[shndx][1]
                syms.append(name)
            rel = collections.defaultdict(list)
            for s in secs:
                if s[2] == 4:
                    for x in range(s[4], s[4] + s[5], 24):
                        off, info, add = struct.unpack_from("<QQq", obj, x)
                        rel[s[7]].append((off, info % 0x100000000, syms[info // 0x100000000], add))
            for s in secs:
                name = s[1]
                if not name.startswith(".text.") or "btree" not in name.replace("btree_search", "") or "11search_tree" in name:
                    continue
                if s[5] < MIN_SIZE:
                    continue
                relocs = sorted(rel.get(s[0], []))
                if any(r[1] not in PCREL for r in relocs):
                    raise RuntimeError(name + ": unsupported relocation type")
                body = obj[s[4]: s[4] + s[5]]
                key = (body, tuple((r[0], r[1], r[3]) for r in relocs))
                if key in seen:
                    continue
                seen.add(key)
                out[name[6:]] = (body, relocs)
    return out, ver


def match(target, va, body, relocs):
    """Return resolved {symbol: S} if target equals body outside relocation fields, else None."""
    mask = bytearray(len(body))
    for off, _typ, _sym, _add in relocs:
        mask[off: off + 4] = b"\x01\x01\x01\x01"
    if any(m == 0 and a != b for a, b, m in zip(target, body, mask)):
        return None
    resolved = {}
    for off, _typ, sym, add in relocs:
        disp, = struct.unpack_from("<i", target, off)
        value = disp + va + off - add
        if resolved.setdefault(sym, value) != value:
            return None
    return resolved


def build(binary, corrupt=None):
    if hashlib.sha256(binary).hexdigest() != base.SHA256:
        raise RuntimeError("target binary SHA-256 mismatch")
    secs = base.sections(binary)
    read = base.va_reader(binary, secs)
    by_size = fde_table(binary, secs)
    claimed = set()
    for sib in SIBLINGS:
        sib_rec = json.loads((ROOT / "research" / "work-items" / sib / "records.json").read_text(encoding="utf-8"))
        claimed.update(int(w["start"], 16) for w in sib_rec["windows"])
    helpers, ver = compiled_helpers()
    rows = []
    taken = set()
    for name in sorted(helpers):
        body, relocs = helpers[name]
        windows = []
        for va in sorted(by_size.get(len(body), [])):
            if va in claimed or va in taken:
                continue
            target = bytearray(read(va, len(body)))
            if corrupt is not None and va == corrupt:
                target[len(target) // 2] ^= 0x01
            resolved = match(bytes(target), va, body, relocs)
            if resolved is not None:
                windows.append((va, resolved, hashlib.sha256(bytes(target)).hexdigest()))
        taken.update(w[0] for w in windows)
        if not windows:
            continue
        twin_variants = len(set(tuple(sorted(w[1].items())) for w in windows))
        masked = 4 * len(relocs)
        for va, resolved, digest in windows:
            rows.append({
                "start": f"0x{va:x}", "end": f"0x{va + len(body):x}", "size": len(body),
                "compiled_symbol": name,
                "twin_windows": len(windows), "twin_target_variants": twin_variants,
                "relocations": len(relocs), "masked_bytes": masked,
                "raw_equal_bytes": sum(1 for a, b in zip(read(va, len(body)), body) if a == b),
                "resolved_targets": sorted(f"0x{v:x}" for v in set(resolved.values())),
                "sha256": digest,
            })
    rows.sort(key=lambda r: int(r["start"], 16))
    starts = [r["start"] for r in rows]
    if len(starts) != len(set(starts)):
        raise RuntimeError("one window matched by two compiled bodies")
    return {
        "work_item": "RE-006-node115-btree-mutation-byte-matches",
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": base.SHA256,
        "compiler": ver,
        "compiler_flags": base.FLAGS,
        "source_sha256": hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
        "summary": {
            "windows": len(rows),
            "bytes": sum(r["size"] for r in rows),
            "raw_equal_windows": sum(1 for r in rows if r["relocations"] == 0),
            "masked_windows": sum(1 for r in rows if r["relocations"]),
            "masked_bytes": sum(r["masked_bytes"] for r in rows),
            "compiled_bodies": len(set(r["compiled_symbol"] for r in rows)),
        },
        "windows": rows,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="regenerate records.json")
    ap.add_argument("--self-test", action="store_true", help="also run the corruption control")
    a = ap.parse_args()
    binary = base.BINARY.read_bytes()
    rec = build(binary)
    text = json.dumps(rec, indent=2) + "\n"
    if a.write:
        RECORDS.write_text(text, encoding="utf-8")
    elif RECORDS.read_text(encoding="utf-8") != text:
        print("records.json is stale", file=sys.stderr)
        return 1
    if a.self_test:
        victim = int(rec["windows"][0]["start"], 16)
        bad = build(binary, corrupt=victim)
        if any(r["start"] == rec["windows"][0]["start"] for r in bad["windows"]):
            print("corruption control did not fail", file=sys.stderr)
            return 1
    summary = rec["summary"]
    print("ok:", summary["windows"], "windows,", summary["bytes"], "B,",
          summary["raw_equal_windows"], "raw-equal,", summary["masked_windows"], "masked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
