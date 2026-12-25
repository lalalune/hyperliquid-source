#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 0x2eeb760: compare the compiled Vec<(String, f64)> collect with node #115.

verify.py --objects DIR [--write]   compare top.rows*.o in DIR; --write refreshes bodies.bin, census.json, shard
verify.py --check                   offline check of the committed bodies.bin against the node (no build)
"""
import argparse, hashlib, json, struct, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
NODE_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, SIZE = 0x2EEB760, 1773
SHARD = ROOT / "research/byte-windows/rust-alloc-p03-asset-name-rows.json"
REL = "research/work-items/RE-012-node115-alloc-p03-asset-name-rows"
WID = "node115-alloc-p03-asset-name-rows-2eeb760"
LABEL = ("dex-registry per-perp record builder (0x2f14cd0, ext::mk of perp_dex.rs fold 0x294b8d0): "
         "Vec<(String, f64)> SpecFromIter over a hybrid L1Map<u64, u64> iterator, asset name from the "
         "per-dex market table (a / 10000 == dex, index a % 10000) and amount / 1e6")
# expected referent per object symbol (substring) -> node VA; GOT slots for type 9
CALLS = {
    "btree..map..Iter": 0x2F07D70,
    "do_reserve_and_handle": 0x2EF3770,
    "drop_in_place": 0x2EE7260,
    "_Unwind_Resume": 0x63F0A50,
}
SLOTS = {
    "_rjem_malloc": 0x64DF480, "memcpy": 0x64DF508, "handle_error": 0x64DF498,
    "_rjem_sdallocx": 0x64DF4A0, "unwrap_failed": 0x64DF830,
}
DATA = {".LCPI7_0": (0x451210, 16), ".LCPI7_1": (0x450170, 16), ".LCPI7_2": (0x4599A0, 8)}
LOCATIONS = (0x6461658, 0x6461708)   # core::panic::Location {file ptr, len, line, col}


def require(ok, what):
    if not ok:
        raise SystemExit("FAIL: " + what)


def node():
    raw = NODE.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == NODE_SHA, "node digest")
    elf = ELFFile(open(NODE, "rb"))
    def read(va, n):
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va < seg["p_vaddr"] + seg["p_filesz"]:
                o = va - seg["p_vaddr"] + seg["p_offset"]
                return raw[o:o + n]
        raise SystemExit("FAIL: unmapped %x" % va)
    return elf, read


def symbols(objdir):
    out = []
    for path in sorted(Path(objdir).glob("top.rows*.o")):
        elf = ELFFile(open(path, "rb"))
        st = elf.get_section_by_name(".symtab")
        for sym in st.iter_symbols():
            if sym["st_info"]["type"] in ("STT_FUNC", "STT_OBJECT") and sym["st_size"]:
                out.append((path, elf, st, sym))
    return out


def relocations(elf, st, sym):
    rows = []
    for rs in elf.iter_sections():
        if isinstance(rs, RelocationSection) and rs["sh_info"] == sym["st_shndx"]:
            for r in rs.iter_relocations():
                rows.append((r["r_offset"] - sym["st_value"], r["r_info_type"], r["r_addend"],
                             st.get_symbol(r["r_info_sym"]).name))
    return sorted(rows)


def object_data(elf, st, name, n, objdir=None):
    found = [(elf, x) for x in st.iter_symbols() if x.name == name and isinstance(x["st_shndx"], int)]
    if not found:
        for path in sorted(Path(objdir).glob("top.rows*.o")):
            other = ELFFile(open(path, "rb"))
            found += [(other, x) for x in other.get_section_by_name(".symtab").iter_symbols()
                      if x.name == name and isinstance(x["st_shndx"], int)]
    (owner, sym), = found
    sec = owner.get_section(sym["st_shndx"])
    return sec.data()[sym["st_value"]:sym["st_value"] + n]


def object_location_file(name, objdir):
    for path in sorted(Path(objdir).glob("top.rows*.o")):
        elf = ELFFile(open(path, "rb"))
        st = elf.get_section_by_name(".symtab")
        for sym in st.iter_symbols():
            if sym.name == name and isinstance(sym["st_shndx"], int):
                sec = elf.get_section(sym["st_shndx"])
                rs = elf.get_section_by_name(".rela" + sec.name)
                r, = [r for r in rs.iter_relocations() if r["r_offset"] == sym["st_value"]]
                tsym = st.get_symbol(r["r_info_sym"])
                tsec = elf.get_section(tsym["st_shndx"])
                n = struct.unpack("<Q", sec.data()[sym["st_value"] + 8:sym["st_value"] + 16])[0]
                o = tsym["st_value"] + r["r_addend"]
                text = tsec.data()[o:o + n].decode()
                return text[text.index("library/"):]
    raise SystemExit("FAIL: no Location " + name)


def node_location_file(va):
    elf = ELFFile(open(NODE, "rb"))
    rd = elf.get_section_by_name(".rela.dyn")
    for r in rd.iter_relocations():
        if r["r_offset"] == va:
            _, read = node()
            n = struct.unpack("<Q", read(va + 8, 8))[0]
            text = read(r["r_addend"], n).decode()
            return text[text.index("library/"):]
    raise SystemExit("FAIL: no relocation for Location %x" % va)


def body(elf, sym):
    sec = elf.get_section(sym["st_shndx"])
    return sec.data()[sym["st_value"]:sym["st_value"] + sym["st_size"]]


def compare(objdir, write):
    _, read = node()
    target = read(START, SIZE)
    syms = symbols(objdir)
    cands = [s for s in syms if "SpecFromIter" in s[3].name and s[3]["st_size"] == SIZE]
    require(len(cands) == 1, "one %d-byte SpecFromIter symbol, got %d" % (SIZE, len(cands)))
    path, elf, st, sym = cands[0]
    mine = body(elf, sym)
    rel = relocations(elf, st, sym)
    mask = set()
    for off, typ, add, _ in rel:
        require(typ in (2, 4, 9) and add == -4, "relocation kind at %d" % off)
        mask.update(range(off, off + 4))
    diff = [i for i in range(SIZE) if i not in mask and mine[i] != target[i]]
    require(not diff, "bytes differ outside relocations at %s" % diff[:8])
    raw_equal = sum(1 for i in range(SIZE) if mine[i] == target[i])
    seen, kinds = {}, {"function": 0, "got": 0, "data": 0}
    for off, typ, add, name in rel:
        dest = START + off + 4 + struct.unpack("<i", target[off:off + 4])[0]
        if typ == 4:
            key = [k for k in CALLS if k in name]
            require(len(key) == 1 and CALLS[key[0]] == dest, "call %s at %d -> %x" % (name, off, dest))
            kinds["function"] += 1
        elif typ == 9:
            key = [k for k in SLOTS if k in name]
            require(len(key) == 1 and SLOTS[key[0]] == dest, "GOT %s at %d -> %x" % (name, off, dest))
            kinds["got"] += 1
        else:
            want = object_data(elf, st, name, 16 if name.startswith(".LCPI7_0") or name == ".LCPI7_1" else 8 if name in DATA else 24, objdir)
            have = read(dest, len(want))
            if name not in DATA:
                # Location {file: &str, line, col}: the file pointer is relocated and the toolchain
                # prefix differs (/rustc/<hash>/ in the node, the local rust-src path here); compare
                # line, column and the path from "library/" on.
                want = (object_location_file(name, objdir), want[16:])
                have = (node_location_file(dest), have[16:])
            require(want == have, "object data %s differs from node %x" % (name, dest))
            if name in DATA:
                va, n = DATA[name]
                require(dest == va, "data %s at %d -> %x" % (name, off, dest))
                kinds["data"] += 1
            else:
                require(dest in LOCATIONS, "location %s at %d -> %x" % (name, off, dest))
                kinds["data"] += 1
        require(seen.setdefault(name, dest) == dest, "one referent per symbol: %s" % name)
    require(len(set(seen.values())) == len(seen), "distinct symbols reach distinct referents")
    consts = {}
    for name, (va, n) in DATA.items():
        got = read(va, n)
        consts[name] = got.hex()
    loc = {}
    for va in LOCATIONS:
        _, ln, line, col = struct.unpack("<QQII", read(va, 24))
        loc[hex(va)] = [node_location_file(va), line, col]
    require(read(0x4599A0, 8) == struct.pack("<d", 1e6), "divisor 1e6")
    require(read(0x451210, 16) == bytes.fromhex("000030430000304500000000") + bytes(4), "u64->f64 lane pattern")
    require(read(0x450170, 16) == struct.pack("<dd", 4503599627370496.0, 1.9342813113834067e25), "u64->f64 biases")
    sha = lambda b: hashlib.sha256(b).hexdigest()
    rec = {
        "start": START, "end": START + SIZE, "component": "dex-registry",
        "symbol": sym.name, "offset": 0, "body_sha256": sha(mine), "target_body_sha256": sha(target),
        "raw_equal_bytes": raw_equal, "operands": kinds, "node_constants": consts, "node_locations": loc,
        "relocations": [{"offset": o, "type": t, "addend": a} for o, t, a, _ in rel],
        "relocation_symbols": [n for _, _, _, n in rel],
    }
    print("window %x..%x %d B: 0 differing bytes outside %d relocation bytes; raw-equal %d; operands %s"
          % (START, START + SIZE, SIZE, len(mask), raw_equal, kinds))
    print("body sha256", sha(mine))
    if write:
        (HERE / "bodies.bin").write_bytes(mine)
        census = {"target_sha256": NODE_SHA, "windows": [rec]}
        (HERE / "census.json").write_text(json.dumps(census, indent=1) + "\n")
        win = {
            "id": WID, "label": LABEL, "component": "dex-registry", "dependency": "rust-alloc", "target": "node115",
            "start": START, "end": START + SIZE, "target_body_sha256": sha(target),
            "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": 0,
                       "length": SIZE, "body_sha256": sha(mine)},
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": "Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length; "
                              "direct call from 0x2f14e2e",
            "evidence": REL + "/census.json",
            "relocations": {"path": REL + "/census.json", "pointer": ["windows", 0, "relocations"]},
        }
        SHARD.write_text(json.dumps({"schema_version": 1, "windows": [win]}, indent=1) + "\n")
    return rec


def check():
    _, read = node()
    target = read(START, SIZE)
    census = json.loads((HERE / "census.json").read_text())
    rec, = census["windows"]
    mine = (HERE / "bodies.bin").read_bytes()
    require(hashlib.sha256(mine).hexdigest() == rec["body_sha256"], "bodies.bin digest")
    require(hashlib.sha256(target).hexdigest() == rec["target_body_sha256"], "target digest")
    mask = set()
    for r in rec["relocations"]:
        mask.update(range(r["offset"], r["offset"] + 4))
    diff = [i for i in range(SIZE) if i not in mask and mine[i] != target[i]]
    require(not diff, "committed body differs outside relocations")
    caller = read(0x2F14E2E, 5)
    require(caller[0] == 0xE8 and 0x2F14E33 + struct.unpack("<i", caller[1:])[0] == START, "caller 0x2f14e2e")
    print("check ok: %d relocation fields, 0 other differences, caller 0x2f14e2e" % len(rec["relocations"]))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--objects")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    if a.check:
        check()
    else:
        compare(a.objects, a.write)
