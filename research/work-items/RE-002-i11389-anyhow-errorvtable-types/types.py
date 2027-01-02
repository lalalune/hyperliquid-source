"""Name the concrete E of the anyhow ErrorVTables at 0x640a500, 0x640a530 and 0x640a560 in node #115.

Static only: reads the #115 ELF (.rela.dyn RELATIVE addends, code bytes) and the byte-window registry.
Run from the repo root: python3 research/work-items/RE-002-i11389-anyhow-errorvtable-types/types.py [--check]
"""
import glob
import json
import re
import struct
import sys
from pathlib import Path

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



ROOT = Path(__file__).resolve().parents[3]
BIN = ROOT / "artifacts/node/115/hl-node"
HERE = Path(__file__).resolve().parent
SLOTS = ["object_drop", "object_ref", "object_boxed", "object_downcast", "object_drop_rest", "object_backtrace"]
TABLES = [0x640A500, 0x640A530, 0x640A560]
SYM = re.compile(r"\$LT\$([A-Za-z0-9_.]+?)\$u20\$as\$u20\$core\.\.fmt\.\.(Debug|Display)")


def load_elf():
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection

    f = open(BIN, "rb")
    e = ELFFile(f)
    rel = {}
    for s in e.iter_sections():
        if isinstance(s, RelocationSection) and s.name == ".rela.dyn":
            for r in s.iter_relocations():
                rel[r["r_offset"]] = r["r_addend"]
    segs = [(s["p_vaddr"], s["p_offset"], s["p_filesz"]) for s in e.iter_segments() if s["p_type"] == "PT_LOAD"]

    def read(va, n):
        for v, o, z in segs:
            if v <= va and va + n <= v + z:
                f.seek(o + va - v)
                return f.read(n)
        raise KeyError(hex(va))

    return rel, read


def load_registry():
    ws = list(json.load(open(ROOT / "research/byte-windows.json"), object_pairs_hook=_strict_object_pairs_264_2334)["windows"])
    for p in sorted(glob.glob(str(ROOT / "research/byte-windows/*.json"))):
        try:
            ws += json.load(open(p), object_pairs_hook=_strict_object_pairs_264_2334).get("windows", [])
        except (ValueError, AttributeError):
            pass
    by = {}
    for w in ws:
        try:
            a = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        except (KeyError, TypeError, ValueError):
            continue
        by.setdefault(a, w)
    return by


def lea_rip(read, at, prefix):
    b = read(at, len(prefix) + 4)
    if b[: len(prefix)] != prefix:
        return None
    return at + len(prefix) + 4 + struct.unpack("<i", b[len(prefix):])[0]


def main():
    rel, read = load_elf()
    reg = load_registry()
    out = []
    for t in TABLES:
        slots = [rel.get(t + 8 * i) for i in range(6)]
        ref = slots[1]
        code = read(ref, 12)
        ok_ref = code[:4] == bytes.fromhex("488d4738") and code[4:7] == bytes.fromhex("488d15") and code[11] == 0xC3
        dyn = lea_rip(read, ref + 4, bytes.fromhex("488d15"))
        dslots = [rel.get(dyn + 8 * i) for i in range(10)]
        names = set()
        meth = []
        for a in dslots[3:8]:
            if a is None:
                continue
            w = reg.get(a)
            lab = w.get("label", "") if w else ""
            m = SYM.search(lab)
            if m:
                names.add(m.group(1).replace("..", "::"))
            meth.append({"addr": hex(a), "window": w["id"] if w else None, "label": lab[:160]})
        out.append({
            "error_vtable": hex(t),
            "slots": {n: (hex(s) if s is not None else None) for n, s in zip(SLOTS, slots)},
            "slot_windows": {n: (reg[s]["id"] if s in reg else None) for n, s in zip(SLOTS, slots)},
            "object_ref_shape_ok": ok_ref,
            "dyn_error_vtable": hex(dyn),
            "dyn_error_methods": meth,
            "E": sorted(names),
        })
    users = dict()
    for a in (0x16BF8E0, 0x16BFAB0, 0x14CBCE0):
        users[hex(a)] = sorted(hex(o) for o, v in rel.items() if v == a)
    out.append(dict(drop_slot_rela_users=users))
    text = json.dumps(out, indent=2) + "\n"
    print(text, end="")
    if "--check" in sys.argv:
        want = (HERE / "types.json").read_text()
        assert text == want, "types.json differs from a fresh run"
        assert all(len(r["E"]) == 1 and r["object_ref_shape_ok"] for r in out if "E" in r), "E not unique"
        print("check ok")


if __name__ == "__main__":
    main()
