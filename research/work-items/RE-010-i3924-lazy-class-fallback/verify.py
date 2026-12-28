"""RE-010 #3924. Resolve the lazy class fallback in both upper deployment gates."""
import hashlib
import os
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUST = ["rustc", "+1.95.0"]
FLAGS = ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin"]
LLD = Path(subprocess.check_output(RUST + ["--print", "sysroot"], text=True).strip()) / (
    "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld")
# Output sections, first VA, length of the checked span, target section.
DATA = {
    ".table": (0x64aa698, 64, ".data.rel.ro"),
    ".panic": (0x64aa750, 24, ".data.rel.ro"),
    ".got": (0x64e71a8, 8, ".got"),
    ".row": (0x64fd9b0, 72, ".data"),
    ".path": (0x44e31f, 76, ".rodata"),
}
POINTERS = {
    0x64aa6b0: 0x561fc40, 0x64aa6b8: 0x5613900, 0x64aa6c0: 0x44e31f,
    0x64aa750: 0x44e31f, 0x64e71a8: 0x64fd9b0, 0x64fd9b0: 0x3d1e770,
}
IMPORTS = {
    "panic_bounds_check": (0x64df620, 0x1680cbf),
    "4Once4call": (0x64df9f0, 0x5c87d50),
    "unwrap_failed": (0x64df830, 0x1680c10),
    "panic_poisoned": (0x64dffd0, 0x5c9d1a0),
}
SHIM = [(77, 2, 0x64aa750), (83, 9, 0x64df830), (89, 9, 0x64dffd0)]


def gate(finish):
    return [(57, 4, 0x4ef4480), (64, 9, 0x64e71a8), (120, 2, 0x64aa698),
            (127, 2, 0x64aa6c0), (146, 9, 0x64df9f0), (206, 4, 0x5201f30), (223, 4, finish)]


BODIES = {
    0x3d1e770: (".initrow", 43, "7default17", []),
    0x52562e0: (".pair", 248, "class_gate_handler", gate(0x55aca20)),
    0x52563e0: (".pair", 248, "class_gate_handler", gate(0x55b2720)),
    0x4ef4480: (".lookup", 213, "3get17", [(109,4,0x4ef4560), (145,4,0x4eff000),
                                             (197,2,0x649e918), (209,9,0x64df620)]),
    0x5613900: (".borrow", 93, "call_once_force", SHIM),
    0x561fc40: (".consume", 93, "vtable.shim", SHIM),
}


def require(test, message):
    if not test:
        raise ValueError(message)


def displacement(b, off):
    return struct.unpack_from("<i", b, off)[0]


def build(folder, mutant=False):
    def run(*args):
        subprocess.run(args, cwd=folder, check=True)

    manifest = ROOT / "research/work-items/RE-004-node115-open-order-row/Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j2",
                    "--manifest-path", manifest], cwd=folder, check=True,
                   env=dict(os.environ, CARGO_PROFILE_RELEASE_LTO="thin", CARGO_TARGET_DIR=str(folder/"map")))
    deps = folder / "map/release/deps"
    lib, = deps.glob("libindexmap-*.rlib")
    src = (HERE / "ext.rs").read_text(encoding="utf-8")
    if mutant:
        require(src.count("class: Class::C0") == 1, "control anchor")
        src = src.replace("class: Class::C0", "class: Class::C2")
    (folder / "ext.rs").write_text(src, encoding="utf-8")
    (folder / "dual.rs").write_bytes((HERE / "dual.rs").read_bytes())
    run(*RUST, *FLAGS, "--crate-type=rlib", "--crate-name=ext", "ext.rs")
    common = [*RUST, *FLAGS, "--extern", "ext=libext.rlib", "--crate-name=cg", "dual.rs",
              "--extern", "indexmap="+str(lib), "-Ldependency="+str(deps)]
    if not mutant:
        run(*common, "--test", "-o", "unit")
        output = subprocess.check_output(["./unit", "--test-threads=1", "--quiet"], cwd=folder)
        require(b"3 passed; 0 failed" in output, "unit tests")
    run(*common, "--crate-type=bin", "--emit=obj", "-Csave-temps")
    run("ar", "x", "libext.rlib")
    objects = sorted(folder.glob("cg.cg.*.rcgu.o"))
    script = (HERE / "layout.ld").read_text(encoding="utf-8")
    frames = {}
    for path in [*objects, *folder.glob("ext.ext.*.rcgu.o")]:
        obj = unwind.Object(path.read_bytes())
        for names, index, start, size in obj.functions():
            name = names[0]
            if "class_gate_handler" in name:
                # Identify the monomorph by the map it passes to get.
                body = obj.body(index, start, size)[0]
                require(body[44:47] == bytes.fromhex("488db9"), "map LEA")
                marker = {0x14d8: "REC", 0x968: "TIMED"}[displacement(body, 47)]
                require(marker in script, "duplicate map")
                script = script.replace(marker, name).replace("GATEOBJ", path.name)
                gate_object = path
            if any(needle in name and size == n for _, n, needle, _ in BODIES.values()):
                frames[name] = obj.frame(index, start)
    objects.sort(key=lambda p: p != gate_object)
    require(len(frames) == 6, "function count")
    (folder / "probe.ld").write_text(script, encoding="utf-8")
    (folder / "local.ver").write_text("{ local: *; };\n", encoding="utf-8")
    run(LLD, "-flavor", "gnu", "--gc-sections", "--emit-relocs", "--no-relax",
        "-shared", "--version-script=local.ver", "-Bsymbolic", "-T", "probe.ld",
        *[p.name for p in objects], "libext.rlib", "-o", "probe")
    return ELFFile(io.BytesIO((folder / "probe").read_bytes())), frames


def relas(elf, name):
    section = elf.get_section_by_name(".rela" + name)
    symbols = elf.get_section(section["sh_link"])
    for r in section.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        yield r["r_offset"], r["r_info_type"], sym.name, sym["st_value"], r["r_addend"]


def compare(native, linked, fields):
    end = 0
    for off, expected in fields:
        if native[end:off] != linked[end:off] or displacement(native, off) != expected:
            return False
        end = off+4
    return native[end:] == linked[end:]


def check_bytes(native, linked, fields=()):
    require(compare(native, linked, fields), "byte comparison")
    for pos in range(len(native)):
        bad = bytearray(native)
        bad[pos] ^= 1
        require(not compare(bad, linked, fields), "mutation survived")
    return len(native)


def verify(folder, node, relative):
    elf, frames = build(folder)
    result = dict(target=SHA, functions=[], data=[], pointers=POINTERS)
    slots = {}
    actual = {}
    for at, kind, name, _, add in relas(elf, ".dyn"):
        if kind == 8:
            actual[at] = add
        elif kind == 6 and not add:
            slots[name] = at
    def pointer_match(entries):
        return {k:v for k,v in entries.items() if any(a <= k < a+n for a,n,_ in DATA.values())} == POINTERS

    require(pointer_match(actual), "linked relative relocations")
    # Zero-filled slots alone cannot distinguish the two identical Once bodies.
    swapped = actual.copy()
    a, b = 0x64aa6b0, 0x64aa6b8
    swapped[a], swapped[b] = swapped[b], swapped[a]
    require(not pointer_match(swapped), "vtable slot control")
    for at, pointer in POINTERS.items():
        require(relative[at] == pointer, "node relative relocation")
    for slot, target in IMPORTS.values():
        require(relative[slot] == target and target in node.fdes, "external slot")
    mutations = 0
    for name, (va, length, section) in DATA.items():
        s = elf.get_section_by_name(name)
        require(s["sh_addr"] == va, "data placement")
        off = node._offset(section, va)
        native, linked = node.data[off:off+length], s.data()[:length]
        require(len(linked) == length, "short data")
        mutations += check_bytes(native, linked)
        require({k:v for k,v in relative.items() if va <= k < va+length} ==
                {k:v for k,v in POINTERS.items() if va <= k < va+length}, "extra pointer")
        result["data"].append(dict(name=name, va=va, native=native.hex(), linked=linked.hex()))
    syms = list(elf.get_section_by_name(".symtab").iter_symbols())
    for va, (section, size, key, expected) in BODIES.items():
        s = elf.get_section_by_name(section)
        symbol, = [sym for sym in syms if sym["st_value"] == va and sym["st_info"]["type"] == "STT_FUNC"]
        require(key in symbol.name and symbol["st_size"] == size, "linked extent")
        frame = node.frame(va)
        cause = unwind.cause(frames[symbol.name], frame)
        require(frame["range"] == size and cause in ("equal", "padding"), "unwind " + cause)
        begin = va - s["sh_addr"]
        native, linked = node.body(va, size), s.data()[begin:begin+size]
        refs, residual = [], []
        if expected:
            rel = sorted(r for r in relas(elf, section) if va <= r[0] < va+size)
            for (p, kind, name, value, add), (off, want_kind, dest) in zip(rel, expected, strict=True):
                require((p-va, kind) == (off, want_kind), "field site")
                placed = p+4+displacement(linked, off)
                require(p+4+displacement(native, off) == dest, "node destination")
                if kind == 9:
                    if dest == 0x64e71a8:
                        require("7DEFAULT" in name and value == 0x64fd9b0 and placed == dest, "default")
                    else:
                        suffix, = [k for k in IMPORTS if IMPORTS[k][0] == dest]
                        require(name.endswith(suffix) and placed == slots[name], "external binding")
                else:
                    require(placed == value+add+4, "PC-relative relocation")
                    if dest == 0x649e918:
                        sec = next(s for s in elf.iter_sections() if s["sh_flags"] & 2 and
                                   s["sh_addr"] <= placed < s["sh_addr"] + s["sh_size"])
                        offset = placed - sec["sh_addr"]
                        line = sec.data()[offset+16:offset+24]
                        require(line == struct.pack("<II",762,26), "map.rs line and column")
                        path = actual[placed]
                        paths = next(s for s in elf.iter_sections() if s["sh_flags"] & 2 and
                                     s["sh_addr"] <= path < s["sh_addr"] + s["sh_size"])
                        size_path = struct.unpack_from("<Q", sec.data(), offset+8)[0]
                        src = path - paths["sh_addr"]
                        suffix = b"/src/map.rs"
                        require(paths.data()[src:src+size_path].endswith(suffix), "compiled map.rs")
                        path_offset = node._offset(".rodata", relative[dest])
                        require(relative[dest] == 0x449ca9 and node.data[path_offset:path_offset+57].endswith(suffix),
                                "target map.rs")
                        require(node.data[node._offset(".data.rel.ro", dest)+16:node._offset(".data.rel.ro",dest)+24] == line, "node line")
                    elif kind == 2:
                        require(placed == dest, "local data")
                    else:
                        helper = {57:"3get17", 109:"4hash17", 145:"4find17", 206:"from_args", 223:"finish"}[off]
                        require(dest in node.fdes and any(sym["st_value"] == placed and helper in sym.name
                                                        for sym in syms), "stand-in helper")
                if dest != placed:
                    residual.append((off, dest-p-4))
                refs.append([off, kind, placed, dest])
        require(len(residual) == {43:0, 93:2, 248:3, 213:4}[size], "residual count")
        mutations += check_bytes(native, linked, residual)
        result["functions"].append(dict(va=va, size=size, fde=frame["fde"], unwind=cause,
            linked=linked.hex(), native=native.hex(), refs=refs, outside=size-4*len(residual),
            raw=sum(a == b for a,b in zip(native, linked, strict=True))))
    pair = elf.get_section_by_name(".pair").data()
    mutations += check_bytes(node.body(0x52563d8, 8), pair[248:256])
    result["padding"] = pair[248:256].hex()
    result["mutations"] = mutations
    return result


def main():
    node = unwind.load_target()
    require(hashlib.sha256(node.data).hexdigest() == SHA, "target digest")
    reloc = node.secs[".rela.dyn"]
    base = reloc["offset"]
    relative = {k:v for k,t,v in struct.iter_unpack("<QQq", node.data[base:base+reloc["size"]]) if t == 8}
    for site, target in [(0x55fa998, 0x52563e0), (0x55fba68, 0x52562e0)]:
        op = node.body(site, 5)
        require(op[0] == 232 and site+5+displacement(op, 1) == target, "router call")
    results = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
            results.append(verify(Path(tmp), node, relative))
    result = results[0]
    require(result == results[1], "second build")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        bad, _ = build(Path(tmp), True)
        changed = bad.get_section_by_name(".initrow").data()
        native = node.body(0x3d1e770, 43)
        require([(i,x,y) for i,(x,y) in enumerate(zip(native, changed, strict=True)) if x != y]
                == [(36, 0, 2)], "class mutant")
        result["class2_initializer"] = changed.hex()
        for row in result["functions"][1:3]:
            off = row["va"] - 0x52562e0
            require(bad.get_section_by_name(".pair").data()[off:off+248].hex() == row["linked"],
                    "control changed a reader")
    content = json.dumps(result, indent=2)+"\n"
    path = HERE/"records.json"
    if sys.argv[1:] == ["--write"]:
        path.write_text(content, encoding="utf-8")
    require(content == path.read_text(encoding="utf-8"), "records")
    print("RE-010 #3924 node #115", SHA)
    for row in result["functions"]:
        print(hex(row["va"]), row["size"], "raw", row["raw"], "outside", row["outside"], row["unwind"])
    print("3 Rust tests per build, including 96 map/class/flag cases. Vtable swap differs.")
    print("Two builds, 6 RELATIVE bindings, 244 data bytes, 8 padding bytes")
    print(result["mutations"], "mutations rejected per build. Class 2 changes initializer only among gate and initializer bodies.")


if __name__ == "__main__":
    main()
