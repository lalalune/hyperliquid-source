"""Check a real count -> size edge with one alert sink for both notifications."""
import os
import re
import struct
import subprocess

from compare import P, elf, frame, need, uw
from size import independent_addition, SIZE, LEV, ALERT

COUNT = 0x4206f70
STORE = 0x42040f0
LABELS = {STORE: "5store17h", COUNT: "6resize17h", SIZE: "9on_change17h", LEV: "15update_leverage17h"}


def source(root):
    lib = independent_addition(root)
    text = lib.read_text().replace("pub struct Address(", "pub struct Address(pub ")
    for fn in ("on_change", "update_leverage"):
        text = text.replace("pub fn " + fn, "pub(crate) fn " + fn)
    lib.write_text(text)
    qty = lib.parent / "qtys/mod.rs"
    qty.write_text(qty.read_text().replace("leverage_update_sink::quantity_alert", "crate::qty::quantity_alert"))

    def module(m):
        path = lib if "leverage-update" in m[1] else P / m[1]
        return f'#[path = "{path.resolve()}"]'

    code = re.sub(r'#\[path = "([^"]+)"\]', module, (P / "typed.rs").read_text())
    code = code.replace("type Users = IndexMap<[u8; 20],", "type Users = IndexMap<notify::Address,")
    code = code[:code.index("#[cfg(not(test))]")] + code[code.index("#[inline(never)]\nfn resize"):]
    code = code.replace("on_change(users, ctx.key, asset, new)",
                        "notify::on_change(users, notify::Address(ctx.key), asset as u64, new)")
    code = code.replace("publish(sink, &key, asset, current)",
                        "notify::update_leverage(sink, &notify::Address(key), asset as u64, NonZeroU32::new(current).unwrap())")
    code = code[:code.index("#[inline(never)]\nfn publish")] + code[code.index("#[cfg(not(test))]\ninclude!"):]
    src = root / "store.rs"
    src.write_text(code)
    return src


def build(root, command, allocator):
    root.mkdir()
    subprocess.run(command + ["--out-dir", root], check=True, env=dict(os.environ, RISK_ALLOCATOR=str(allocator)))
    found = {}
    for obj in sorted(root.glob("*.o")):
        for name, (code, refs) in elf.functions(obj.read_bytes()).items():
            for va, label in LABELS.items():
                if label in name:
                    need(va not in found, "duplicate integrated body")
                    found[va] = name, code, refs, frame(obj, name)
    need(found.keys() == LABELS.keys(), "missing integrated body")
    return found


def compare_link(t, root, deps, rust, flags, count_sites):
    folder = root / "linked"
    folder.mkdir()
    src = source(folder)
    allocator = (root / "first/allocator.rs").resolve()
    opts = ["-Ccodegen-units=2" if x.startswith("-Ccodegen-units=") else x for x in flags]
    print("integrated", *rust[:-1], "<tmp>/linked/store.rs <locked dependencies>", *opts)
    command = rust[:-1] + [src] + deps + opts
    funcs = build(folder / "first", command, allocator)
    need(funcs == build(folder / "again", command, allocator), "integrated rebuild")
    src.write_text(src.read_text() + """
// A second caller of the same deque specialization, used only in this build.
pub fn insert_row(
    rows: &mut std::collections::VecDeque<(usize, Position)>,
    index: usize,
    asset: usize,
    row: Position,
) {
    rows.insert(index, (asset, row));
}
""")
    variant = build(folder / "deque", command, allocator)
    need(variant == build(folder / "deque-repeat", command, allocator), "deque rebuild")
    for va in (COUNT, SIZE, LEV):
        _, code, refs, f = funcs[va]
        _, alt, rel, g = variant[va]
        need((code, elf.strip(refs), f) == (alt, elf.strip(rel), g), "changed notification")
    _, body, refs, _ = variant[STORE]
    need((len(body), len(refs)) == (995, 16), "deque control")
    need(refs[3]["kind"] == 4 and "insert_mut" in refs[3]["symbol"]
         and not any("wrap_copy" in r["symbol"] or "4grow" in r["symbol"] for r in refs),
         "out-of-line insert")
    print("second deque caller", len(body), "fields", len(refs), "insert_mut at field", refs[3]["offset"])
    print("object", body.hex())
    target = uw.load_target()
    bindings = {}
    reports = 0
    for va in LABELS:
        _, code, refs, f = funcs[va]
        raw = t.read(va, t.fde_extent(va))
        print(hex(va), "integrated", len(code), len(raw), len(refs), "fields")
        print("object", code.hex())
        if va == STORE:
            need((len(code), len(raw), len(refs)) == (1168, 988, 21), "integrated store")
            for index, callee, kind in [(7, COUNT, 4), (8, LEV, 9)]:
                r = refs[index]
                need(r["symbol"].removeprefix(".text.") == funcs[callee][0] and r["kind"] == kind, "store edge")
                print("store field", r["offset"], hex(callee), kind)
            continue
        g = target.frame(va)
        need(len(raw) == len(code) and all(f[k] == g[k] for k in f if k != "start"), "integrated frame")
        sites = count_sites if va == COUNT else [
            0x4717860, 0x47172c0, 0x3ed2d10, 0x648ba68, ALERT,
            0x648ba68 if va == SIZE else 0x648bd40, ALERT, 0x648bb70, ALERT,
            0x648bb70, ALERT, 0x6493b48, 0x64df620]
        placed = bytearray(code)
        for r, addr in zip(refs, sites, strict=True):
            sym, off = r["symbol"], r["offset"]
            need(r["width"] == 4 and r["addend"] == -4 and code[off:off+4] == bytes(4), "operand")
            if addr == SIZE:
                need(sym.removeprefix(".text.") == funcs[SIZE][0] and r["kind"] == 4 and off == 242, "size edge")
            if addr == ALERT:
                reports += 1
                need("quantity_alert" in sym and r["kind"] == 9, "shared report")
            need(r["kind"] in (2, 4, 9), "integrated relocation kind")
            print(hex(va), off, r["kind"], hex(addr))
            need(bindings.setdefault(sym, addr) == addr, "conflicting integrated reference")
            struct.pack_into("<i", placed, off, addr-va-off-4)
        need(placed == raw and elf.bp.compare(code, raw, elf.strip(refs))["relocation_qualified"], "integrated placement")
        print(hex(va), "placed", len(code), "CFA", f["cfa"].hex())
    need(reports == 10 and list(bindings.values()).count(ALERT) == 1, "multiple report symbols")
    print("direct count to size, one report symbol across three bodies")
