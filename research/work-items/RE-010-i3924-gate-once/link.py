"""RE-010 #3924. Follow both deployment gates through LazyLock and the std futex Once."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from collections import Counter

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
sys.path.insert(0, str(PACKETS / "RE-010-i3924-class-lookup-chain"))
import verify as chain
from verify import require, unwind

INIT, RECORD, TIMED = 0x3d1e770, 0x52562e0, 0x52563e0
BORROW, CONSUME, ONCE = 0x5613900, 0x561fc40, 0x5c87d50
VT, ROW, PATH = 0x64aa698, 0x64fd9b0, 0x44e31f
SIZE = {INIT: 43, RECORD: 248, TIMED: 248, BORROW: 93, CONSUME: 93, ONCE: 540}
STD = PACKETS / "RE-002-node115-std-table-link/linked-comparison.json"


def i32(data, pos):
    return struct.unpack_from("<i", data, pos)[0]


def archive(path, match=None):
    members = subprocess.check_output(["ar", "t", path], text=True).splitlines()
    names = [x for x in members if x.endswith(".rcgu.o")]
    if match:
        name, = [x for x in names if match in subprocess.check_output(["ar", "p", path, x])]
    else:
        name, = names
    return unwind.Object(subprocess.check_output(["ar", "p", path, name]))


def inputs(tmp):
    _, _, lookup = chain.build(tmp, False)
    plain = archive(tmp/"libext.rlib", b".text._ZN52_")
    # Place the initializer in a compilation unit with another row user.
    (tmp/"row.rs").write_bytes((tmp/"ext.rs").read_bytes() + (HERE/"accessor.rs").read_bytes())
    subprocess.run([*chain.RUST, *chain.FLAGS, "-Ccodegen-units=1", "--crate-type=rlib",
                    "--crate-name=ext", "row.rs", "-o", "librow.rlib"], cwd=tmp, check=True)
    ext = archive(tmp/"librow.rlib")
    sysroot = subprocess.check_output([*chain.RUST, "--print", "target-libdir"], text=True)
    lib, = Path(sysroot.strip()).glob("libstd-*.rlib")
    std = archive(lib)
    sources = {}
    old, = [s for names, s, _, n in plain.functions() if n == SIZE[INIT]]
    objpaths = sorted(tmp.glob("cg.cg.*.rcgu.o"))
    for obj in [ext, std] + [unwind.Object(p.read_bytes()) for p in objpaths]:
        for names, s, start, n in obj.functions():
            name = names[0]
            if obj is ext and "7default17" in name:
                va = INIT
                require(plain.section(old) == obj.section(s), "control code changed")
                require(plain.frame(old, 0)["cfa"] == obj.frame(s, 0)["cfa"] + bytes(4), "padding")
            elif obj is std and name.endswith("4Once4call"):
                va = ONCE
            elif "class_gate_handler" in name:
                va = {0x14d8: RECORD, 0x968: TIMED}[i32(obj.section(s), 47)]
                require(chain.child(obj, s, 57) == lookup[chain.GET], "lookup edge")
            elif n == 93 and "call_once_force" in name:
                va = BORROW
            elif n == 93 and "vtable.shim" in name:
                va = CONSUME
            else:
                continue
            require(not start and va not in sources and n == SIZE[va] == len(obj.section(s)), "FUNC")
            sources[va] = obj, s, name
    require(sources.keys() == SIZE.keys(), "selection")
    # Relink with the extra row user, both gates and all four selected lookup bodies.
    gates, = [p for p in objpaths if sources[RECORD][2].encode() in p.read_bytes()
              and any("class_gate_handler" in names[0] for names, *_ in
                      unwind.Object(p.read_bytes()).functions())]
    script = (tmp/"probe.ld").read_text()
    old_script = (chain.OLD/"layout.ld").read_text()
    for k in (".path", ".initrow", ".pair", ".borrow", ".consume", ".table", ".panic", ".row"):
        line, = [line for line in old_script.splitlines() if line.startswith(" "+k+" ")]
        marker = {".path": ".writer", ".initrow": ".writer", ".table": ".got", ".panic": ".got",
                  ".row": "/DISCARD/"}.get(k, ".text ")
        script = script.replace(" "+marker, line+"\n "+marker, 1)
    script = script.replace("GATEOBJ", gates.name).replace("REC", sources[RECORD][2])
    script = script.replace("TIMED", sources[TIMED][2]).replace("0x64df520", "0x64e71a8")
    (tmp/"both.ld").write_text(script)
    objpaths.sort(key=lambda p: p != gates)
    subprocess.run([chain.LLD, "-flavor", "gnu", "--gc-sections", "--emit-relocs", "--no-relax",
                    "-shared", "--version-script=local.ver", "-Bsymbolic", "-T", "both.ld",
                    *[p.name for p in objpaths], "librow.rlib", "-o", "both"], cwd=tmp, check=True)
    link = ELFFile(io.BytesIO((tmp/"both").read_bytes()))
    return sources, lookup[chain.GET], link


def replay(node, elf, tmp):
    sources, get, link = inputs(tmp)
    report = json.loads(STD.read_text())
    row, = [x for x in report["records"] if x["id"] == "node115-std-5c87d50"]
    std, once, name = sources[ONCE]
    require(report["target_sha256"] == chain.SHA and name == row["source_symbol"], "std symbol")
    require(hashlib.sha256(std.section(once)).hexdigest() == row["source_sha256"], "std source")
    require([(off, typ, a) for off, (typ, _, a) in sorted(std.relocations(once).items())] ==
            [tuple(x[:3]) for x in row["fields"]], "std relocations")
    blocks, frames, fields = {}, [], []
    counts = Counter()

    def add(va, data, group):
        if va in blocks:
            require(blocks[va] == data, "sharing")
            return
        blocks[va] = bytes(data)
        counts[group] += len(data)

    sec = elf.get_section_by_name(".rela.dyn")
    dyn = list(struct.iter_unpack("<QQq", sec.data()))
    symbols = elf.get_section(sec["sh_link"])
    rows = {a: i for i, (a, _, _) in enumerate(dyn)}

    def dynamic(at, value, symbol=None):
        index = rows[at]
        info = 8
        if symbol:
            sym, = [i for i, s in enumerate(symbols.iter_symbols()) if s.name == symbol]
            info = (sym << 32) | 6
        add(sec["sh_addr"] + 24*index, struct.pack("<QQq", at, info, value), "rela")

    def slot(dest):
        at, = [a for a, k, v in dyn if k == 8 and v == dest]
        dynamic(at, dest)
        add(at, bytes(8), "pointers")
        return at

    imports = {key: slot(addr) for key, addr in [
        ("4Once4call", ONCE), ("unwrap_failed", 0x1680c10),
        ("panic_poisoned", 0x5c9d1a0), ("panic_fmt", 0x1680e80)]}
    # The generic default row is read through its GOT entry, then called indirectly.
    ext, init, init_name = sources[INIT]
    default, = [(ext.text(x), s) for x, _, s, v, n in ext.syms if n == 72 and "7DEFAULT" in ext.text(x)]
    dname, data = default
    add(ROW, ext.section(data), "row")
    (off, (k, sym, a)), = ext.relocations(data).items()
    require((off, k, a, ext.syms[sym][2]) == (0, 1, 0, init), "initializer reference")
    dynamic(ROW, INIT)
    imports[dname] = slot(ROW)
    require(ext.section(data)[64:] == struct.pack("<Q", 3), "initial state")

    # Follow the vtable referenced by the gate, then distinguish its two code pointers.
    g, s, _ = sources[RECORD]
    table, delta = chain.code_ref(g, g.relocations(s)[120])
    require(delta == -4 and len(g.section(table)) == 40, "vtable extent")
    add(VT, g.section(table), "vtable")
    methods = {}
    for off, (kind, idx, delta) in g.relocations(table).items():
        pc, = [p for p in (BORROW, CONSUME) if sources[p][:2] == (g, g.syms[idx][2])]
        require((kind, delta) == (1, 0), "method relocation")
        dynamic(VT+off, pc)
        methods[off] = pc
    code = std.section(once)
    require(code[0xf4:0xf7] == bytes.fromhex("ff5020") and methods == {24: CONSUME, 32: BORROW},
            "dispatch through second slot")
    require(methods[code[0xf6]] != methods[24], "slot swap")

    for pc, (obj, s, _) in sources.items():
        if pc in (INIT, ONCE):
            continue
        offset, va = (127, VT+40) if pc in (RECORD, TIMED) else (77, 0x64aa750)
        loc, delta = chain.code_ref(obj, obj.relocations(s)[offset])
        rec = obj.section(loc)
        require(delta == -4 and len(rec) == 24, "location")
        (at, (kind, sym, extra)), = obj.relocations(loc).items()
        require((at, kind, extra) == (0, 1, 0), "path reference")
        path = obj.section(obj.syms[sym][2])[:77]
        require(path.endswith(b"/sync/once.rs\0") and len(path) == 77, "once path")
        add(PATH, path, "path")
        add(va, rec, "locations")
        dynamic(va, PATH)

    # Keep the std table-link packet's independently selected addresses.
    bindings = {off: row["bindings"][i] for off, _, _, i in row["fields"]}
    require(bindings[488] == imports["panic_fmt"], "panic slot")
    for at, symbol in [(45, "syscall"), (52, "__errno_location")]:
        dynamic(bindings[at], 0, symbol)
        add(bindings[at], bytes(8), "pointers")
    jt, delta = chain.code_ref(std, std.relocations(once)[300])
    table_words = bytearray(std.section(jt))
    require(delta == -4 and table_words == bytes(16), "table")
    require(set(std.relocations(jt)) == {0, 4, 8, 12}, "cases")
    for at, rel in std.relocations(jt).items():
        section, offset = std.place(rel)
        require(section == once and 0 <= offset-at < SIZE[ONCE], "switch arm")
        struct.pack_into("<i", table_words, at, ONCE+offset-bindings[300]-at)
    add(bindings[300], table_words, "switch")
    lit, delta = chain.code_ref(std, std.relocations(once)[474])
    require(delta == -4 and len(std.section(lit)) == 42, "poison literal")
    add(bindings[474], std.section(lit), "literal")
    require(node.frame(0x5201f30)["range"] == 6304, "clone boundary")
    continuations = {RECORD: 0x55aca20, TIMED: 0x55b2720}
    from_args, finishes = set(), set()
    for pc, (obj, s, name) in sorted(sources.items()):
        data = bytearray(obj.section(s))
        if pc in continuations:
            require(obj is g and chain.code_ref(g, g.relocations(s)[120]) == (table, -4), "shared table")
            require(node.frame(continuations[pc])["range"] == 23803, "continuation")
            require(data[136:141] == bytes.fromhex("be01000000"), "force")
        for off, (kind, sym, delta) in sorted(obj.relocations(s).items()):
            key, _, section, value, _ = obj.syms[sym]
            label = obj.text(key) or obj.section_name(section)
            require(delta == -4 and not value and not i32(data, off), "text input")
            if pc == ONCE:
                dest = bindings[off]
            elif kind == 9:
                dest, = [v for k, v in imports.items() if label.endswith(k)]
                if off == 146:
                    require(label == sources[ONCE][2], "Once symbol")
            elif kind == 2:
                dest = {77: 0x64aa750, 120: VT, 127: VT+40}[off]
            else:
                require(kind == 4 and pc in continuations, "PLT32")
                if off == 57:
                    require(label == get, "lookup")
                    dest = chain.GET
                elif off == 206:
                    require("from_args" in label, "clone boundary")
                    from_args.add(label)
                    dest = 0x5201f30
                else:
                    require(off == 223 and "finish17" in label, "continuation boundary")
                    finishes.add(label)
                    dest = continuations[pc]
            fields.append([pc, off, kind, label, dest])
            struct.pack_into("<i", data, off, dest+delta-pc-off)
        add(pc, data, "text")
    require(len(from_args) == 1 and len(finishes) == 2 and len(fields) == 30, "edge count")

    header = elf.get_section_by_name(".eh_frame_hdr")
    hb, h = header["sh_addr"], header.data()
    require(h[:4] == bytes([1, 27, 3, 59]) and len(h) == 12+8*i32(h, 8), "header")
    index = {hb+i32(h, i): i for i in range(12, len(h), 8)}
    # Neighbours in physical FDE order can differ from neighbours in PC order.
    physical = sorted(hb+i32(h, i+4) for i in index.values())
    for pc, (obj, s, _) in sorted(sources.items()):
        frame = node.frame(pc)
        require(unwind.cause(obj.frame(s, 0), frame) == "equal", "unwind")
        sh, a, b, (common, _), base = obj._sites[s, 0]
        fde = bytearray(obj.section(sh)[a:b])
        rels = obj.relocations(sh)
        require(obj.place(rels[a+8]) == (s, 0) and not i32(fde, 8), "initial PC")
        require(i32(fde, 4) == a+4-base and i32(fde, 12) == SIZE[pc], "frame bounds")
        i = index[pc]
        j = physical.index(hb+i32(h, i+4))
        prev = physical[j-1]
        before = node._record_bytes(prev)
        va = prev+len(before)
        cie = prev+4-i32(before, 4)
        require(va+len(fde) == physical[j+1], "packing")
        struct.pack_into("<Ii", fde, 4, va+4-cie, pc-va-8)
        if pc == ONCE:
            common = bytearray(common)
            personality = slot(0x5cad7b0)
            section, pos = obj.place(rels[base+19])
            require(not pos and obj.section(section) == bytes(8), "DW.ref")
            (at, (typ, sym, delta)), = obj.relocations(section).items()
            require((at, typ, delta) == (0, 1, 0) and
                    obj.symbol(sym).endswith("rust_eh_personality"), "personality symbol")
            struct.pack_into("<i", common, 19, personality-cie-19)
            lsda, pos = obj.place(rels[a+17])
            require(pos == 0 and obj.section(lsda) == frame["lsda"] + bytes(3), "LSDA")
            require(frame["sites"][1] == (232, 15, 492, 0), "cleanup range")
            add(0x3ff368, obj.section(lsda), "lsda")
            struct.pack_into("<i", fde, 17, 0x3ff368-va-17)
        add(cie, common, "cie")
        add(va, fde, "fde")
        add(hb+i, struct.pack("<ii", pc-hb, va-hb), "index")
        frames.append([pc, prev, va, len(fde), cie, hb+i])

    end = mutations = 0
    segments = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    for at, expected in sorted(blocks.items()):
        require(at >= end, "overlapping blocks")
        end = at+len(expected)
        segment, = [s for s in segments if s["p_vaddr"] <= at and end <= s["p_vaddr"]+s["p_filesz"]]
        start = segment["p_offset"]+at-segment["p_vaddr"]
        observed = node.data[start:start+len(expected)]
        require(observed == expected, f"raw block {at:#x}")
        for off in range(len(expected)):
            bad = bytearray(expected)
            bad[off] ^= 1
            require(bad != observed, "corruption")
            mutations += 1
    # Compare the ordinary link separately. Track every residual and reject bad bindings.
    lld, controls = {}, []
    for pc, (obj, s, name) in sorted(sources.items()):
        expected = blocks[pc]
        if pc != ONCE:
            actual = chain.read(link, pc, len(expected))
            differences = [i for i, (a, b) in enumerate(zip(actual, expected)) if a != b]
            allowed = {RECORD: [146, 206, 223], TIMED: [146, 206, 223],
                       BORROW: [83, 89], CONSUME: [83, 89], INIT: []}[pc]
            require(all(any(off <= i < off+4 for off in allowed) for i in differences)
                    and all(any(off <= i < off+4 for i in differences) for off in allowed),
                    f"ordinary link {pc:#x}: {differences}")
            lld[hex(pc)] = dict(bytes=actual.hex(), differences=differences)
        for addr, off, _, _, dest in fields:
            if addr != pc:
                continue
            bad_dest = dest+8
            if off == 223 and pc in continuations:
                bad_dest = continuations[TIMED if pc == RECORD else RECORD]
            bad = bytearray(expected)
            struct.pack_into("<i", bad, off, bad_dest-pc-off-4)
            require(bad != node.body(pc, SIZE[pc]), "wrong binding")
            controls.append([pc, off, bad_dest])
    for at in (ROW, VT, VT+40, 0x64aa750, PATH):
        require(chain.read(link, at, len(blocks[at])) == blocks[at], "LLD data")
    pointers = {r["r_offset"]: r["r_addend"] for r in link.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
    for at in (ROW, VT+24, VT+32, VT+40, 0x64aa750, imports[dname]):
        require(pointers[at] == dyn[rows[at]][2], "LLD pointer")
    require(chain.read(link, RECORD+248, 8) == node.body(RECORD, 256)[248:], "alignment")
    return dict(target=chain.SHA, counts=dict(counts), mutations=mutations, fields=fields,
                ordinary_link=lld, bad_bindings=controls,
                frames=frames, blocks={hex(a): b.hex() for a, b in sorted(blocks.items())})


def main():
    node = unwind.load_target()
    require(hashlib.sha256(node.data).hexdigest() == chain.SHA, "target")
    elf = ELFFile(io.BytesIO(node.data))
    records = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir="work") as folder:
            records.append(replay(node, elf, Path(folder).resolve()))
    first, second = records
    require(first == second, "two builds")
    out = HERE/"records.json"
    raw = json.dumps(first, indent=2, sort_keys=True)+"\n"
    if sys.argv[1:] == ["--write"]:
        out.write_text(raw)
    require(out.read_text() == raw, "records")
    print("RE-010 #3924 node #115", chain.SHA)
    print("Raw bytes", first["counts"])
    print("Two builds, 30 text relocations,", first["mutations"], "byte changes rejected per build")


if __name__ == "__main__":
    main()
