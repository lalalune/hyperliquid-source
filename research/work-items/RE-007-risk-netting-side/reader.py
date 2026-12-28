"""Link the netting side to the position reader and follow both map paths."""
from io import BytesIO
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

import joined
from joined import A, OUT, IO, INNER, P, RUST, elf, need, uw

UPDATE = P.parent / "RE-007-risk-netting-update"
sys.path.insert(0, str(UPDATE))
import resolve

READ, DEFAULT, RING, INIT = 0x42051d0, 0x420adb0, 0x455cb20, 0x44e9f40
TABLE, SEARCH, BASE = resolve.RESOLVE, resolve.SEARCH, resolve.TABLES
SLOTS = {0x64e7b48: READ, 0x64e6dc0: TABLE, 0x64df830: 0x1680c10,
         0x64df9f0: 0x5c87d50, 0x64fda80: INIT, BASE: 0x38dfb50}
SITES = {
    READ: [RING, DEFAULT, 0x64768a8, 0x64df830],
    DEFAULT: [0x64e6dc0, 0x64768a8, 0x64df830],
    TABLE: [BASE, BASE, SEARCH, BASE, BASE, 0x646ea10, 0x646ea38, 0x64df9f0, 0x64768c0, 0x64df830],
    RING: [], SEARCH: [], INIT: [],
}


def source(root):
    root.mkdir()
    # Keep the same nonzero tier model as the writeback experiment.
    resolve.source(root / "writeback")
    model = (root / "writeback/assets.rs").read_text(encoding="utf-8")
    model = model.replace("pub fn perp_default_leverage_", "pub(crate) fn perp_default_leverage_")
    # Export only the resolver at the indirect ABI boundary in this temporary copy.
    model = model.replace("#![forbid(unsafe_code)]", "#![deny(unsafe_code)]")
    model = model.replace("pub fn perp_margin_table_",
                          "#[allow(unsafe_code)] #[no_mangle] pub fn perp_margin_table_")
    (root / "assets.rs").write_text(model, encoding="utf-8")
    prior = (P.parent / "RE-004-node115-defaults-and-chain-next/lib.rs").read_text(encoding="utf-8")
    prior = "use super::{Map as L1Map, Position};\nuse std::collections::VecDeque;\n" + prior[
        prior.index("impl<K, V> Default"):prior.index("type RateChain3")]
    prior = prior.replace("pub map: L1Map<u64, u64>", "pub map: L1Map<usize, Position>")
    (root / "prior.rs").write_text(prior, encoding="utf-8")
    transition = (UPDATE / "transition.rs").read_text(encoding="utf-8")
    for i in (0, 1):
        transition = transition.replace(f"p.funding[{i}]", f"p.fields[{i+1}]")
    (root / "math.rs").write_text(transition, encoding="utf-8")
    code = (P / "joined.rs").read_text(encoding="utf-8")
    code = code[:code.index("#[path =")] + code[code.index("mod prior;"):]
    code = code[:code.index("use std::num::NonZeroU32;")] + (
        "pub mod assets;\nuse assets::{Map, Leverage};\n" + code[code.index("#[derive(Clone, Copy)]\n#[repr(C)]"):])
    code = code.replace("pre: [u64; 12]", "meta: assets::PerpMeta")
    code = code.replace("opaque: u64,\n    funding: [u64; 2],\n    extra: u64,", "fields: [u64; 4],")
    code = code.replace('#[path = "../RE-007-risk-netting-update/transition.rs"]', '')
    code = code.replace("../RE-", str(P.parent.resolve()) + "/RE-")
    code = code.replace("    fn position(a: &Account, asset: u64, state: &State) -> Position;", "")
    code = code.replace("unsafe { position(a, *c.asset, s) }", "position(a, *c.asset as usize, s)")
    src = root / "side.rs"
    src.write_text(code + (P / "reader.rs").read_text(encoding="utf-8"), encoding="utf-8")
    return src


def build(root, deps):
    src = source(root)
    subprocess.run(RUST + deps + [src, "--out-dir", root], check=True)
    return bind_archive(root / "libside.a")


def bind_archive(lib):
    objects = []
    for name in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if name.startswith("side.side."):
            data = subprocess.check_output(["ar", "p", lib, name])
            objects.append((data, elf.functions(data)))
    rows = joined.bind(objects)

    def follow(va, name):
        (unit, funcs), = [(b, f) for b, f in objects if name in f]
        obj = uw.Object(unit)
        (_, sec, off, size), = [f for f in obj.functions() if name in f[0]]
        code, refs = funcs[name]
        frame = obj.frame(sec, off)
        need(frame["range"] == size == len(code), "symbol/FDE")
        rows[va] = name, code, refs, frame, unit

    for parent, field, kind, callee, marker in [
        (A, 215, 9, READ, "position"), (READ, 188, 4, RING, "binary_search_by"),
        (READ, 249, 4, DEFAULT, "perp_default_leverage_420adb0"),
        (DEFAULT, 94, 9, TABLE, "perp_margin_table_3c43150"),
        (TABLE, 221, 4, SEARCH, "binary_search_by"),
    ]:
        r, = [ref for ref in rows[parent][2] if ref["offset"] == field]
        need(r["kind"] == kind and marker in r["symbol"], "callee")
        follow(callee, r["symbol"])

    caller = ELFFile(BytesIO(rows[A][-1]))
    lazy = rows[A][2][1]["symbol"]
    data = caller.get_section_by_name(lazy).data()
    r, = caller.get_section_by_name(".rela"+lazy).iter_relocations()
    name = caller.get_section_by_name(".symtab").get_symbol(r["r_info_sym"]).name
    need((r["r_offset"], r["r_info_type"], r["r_addend"]) == (0, 1, 0) and "perp_default" in name, "initializer")
    follow(INIT, name)
    return rows, data


def verify(t, node, rows, lazy):
    sec = t.secs[".rela.dyn"]
    dyn = {o: v for o, k, v in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    for slot, dest in SLOTS.items():
        need(dyn[slot] == dest, "RELATIVE")
        print("RELATIVE", hex(slot), hex(dest))
    need(len(lazy) == 128 and lazy == elf.rodata(t, 0x64fda80, 128), "typed default")
    print("empty account", lazy.hex())
    shared = {}
    for va, sites in SITES.items():
        _, code, refs, frame, _ = rows[va]
        raw = t.read(va, t.fde_extent(va))
        native = node.frame(va)
        for key in ("range", "cie", "personality", "cfa", "lsda", "types", "sites", "filters"):
            if key == "cfa" and va == INIT:
                print("initializer CFA", frame[key].hex(), native[key].hex())
                need(not any(frame[key]) and not any(native[key]), "leaf DW_CFA_nop")
            else:
                need(frame[key] == native[key], (hex(va), key))
        for r, dest in zip(refs, sites, strict=True):
            name = r["symbol"]
            if dest in (RING, DEFAULT, SEARCH):
                need(r["kind"] == 4 and name == rows[dest][0], "PLT32")
            elif dest in (0x64e6dc0, 0x64df830, 0x64df9f0):
                marker = {0x64e6dc0: rows[TABLE][0], 0x64df830: "unwrap_failed", 0x64df9f0: "Once4call"}[dest]
                need(r["kind"] == 9 and marker in name, "GOT")
            else:
                need(r["kind"] == 2 and (dest == BASE or name.startswith(".data.rel.ro.")), "data")
            print("field", hex(va), r["offset"], r["kind"], r["addend"], hex(dest))
        placed = resolve.place(va, code, refs, sites, shared)
        need(len(code) == len(raw) and placed == raw, "full placement")
        metrics = elf.bp.compare(code, raw, elf.strip(refs))
        need(metrics["relocation_qualified"] or metrics["raw_equal"], "mask")
        print(hex(va), "raw", metrics["raw_equal_bytes"], "placed", len(raw), "CFA", frame["cfa"].hex())
        print("object", code.hex())
        print("target", raw.hex())
        for i in range(len(code)):
            bad = bytearray(raw)
            bad[i] ^= 1
            masked = elf.bp.compare(code, bytes(bad), elf.strip(refs))
            field = any(r["offset"] <= i < r["offset"]+4 for r in refs)
            need(masked["relocation_qualified"] == field and placed != bad, "mutation")
        need(all(t.read(va+d, len(raw)) != placed for d in (-1, 1)), "shift")
    for va, index, wrong in [(READ, 0, SEARCH), (TABLE, 2, RING), (DEFAULT, 0, TABLE)]:
        bindings = SITES[va].copy()
        bindings[index] = wrong
        _, code, refs, _, _ = rows[va]
        need(resolve.place(va, code, refs, bindings, {}) != t.read(va, len(code)), "incorrect callee")
    print("six bodies", sum(len(rows[v][1]) for v in SITES), "edits, 12 shifts, three wrong edges rejected")


def main():
    t, node = elf.Target(), uw.load_target()
    print("RE-007 #3916 node #115", elf.TARGET_SHA256)
    deps = joined.dependencies()
    print("twice", *RUST)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        rows, lazy = build(root/"first", deps)
        again, other = build(root/"second", deps)
        need(lazy == other, "lazy bytes")
        for a in rows:
            need(rows[a][:4] == again[a][:4], "repeat")
        alternate, _ = build(root/"alternate", joined.dependencies(True))
        for a in rows:
            need(rows[a][1] == alternate[a][1] and rows[a][3] == alternate[a][3], "alternate")
            need(elf.strip(rows[a][2]) == elf.strip(alternate[a][2]), "alternate fields")
        joined.caller(t, rows)
        verify(t, node, rows, lazy)
        joined.lookup(t, node, rows, alternate)
        joined.compare(t, node, rows[A][-1], {a: rows[a][:3] for a in (OUT, IO, INNER)})
        measured = set(rows) - {A, joined.MOVE}
        print("joint", len(measured), "bodies", sum(len(rows[a][1]) for a in measured),
              "bytes", sum(len(rows[a][2]) for a in measured), "fields")


if __name__ == "__main__":
    main()
