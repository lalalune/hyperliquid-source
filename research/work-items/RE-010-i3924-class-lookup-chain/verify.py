"""RE-010 #3924. Follow the actual class-gate relocations to the shared lookup helpers."""
from pathlib import Path
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
OLD = ROOT / "research/work-items/RE-010-i3924-lazy-class-fallback"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUST = ["rustc", "+1.95.0"]
FLAGS = ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin"]
LLD = Path(subprocess.check_output(RUST + ["--print", "sysroot"], text=True).strip()) / (
    "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld")
GET, HASH, FIND, WRITE = 0x4ef4480, 0x4ef4560, 0x4eff000, 0x4ecead0
BOUNDS, ADD = 0x64df620, 0x64df520
SLOTS = {BOUNDS: ("panic_bounds_check", 0x1680cbf), ADD: ("panic_const_add_overflow", 0x1681da0)}
LOC = {
    0x649e918: ("GETLOC", b"/src/map.rs", 762, 26),
    0x649e948: ("CORELOC", b"/src/map/core.rs", 59, 35),
    0x649eb08: ("FIRSTLOC", b"/hashbrown-0.15.2/src/raw/mod.rs", 88, 9),
    0x649eb20: ("SECONDLOC", b"/hashbrown-0.15.2/src/raw/mod.rs", 89, 9),
    0x649eb38: ("THIRDLOC", b"/hashbrown-0.15.2/src/raw/mod.rs", 1886, 29),
}
FDE = {
    GET: ("LOOKUP", 213, "3get17", {109:HASH, 145:FIND, 197:0x649e918, 209:BOUNDS}),
    HASH: ("KEYHASH", 363, "4hash17", {117:WRITE}),
    FIND: ("SEARCH", 316, "4find17", {242:0x649eb20, 248:ADD, 277:0x649eb38, 283:ADD,
                                     290:0x649e948, 299:BOUNDS, 306:0x649eb08, 312:ADD}),
    WRITE: ("WRITER", 471, "Hasher5write", {}),
}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def child(obj, section, offset):
    kind, idx, add = obj.relocations(section)[offset]
    require((kind, add) == (4, -4), "direct call")
    return obj.text(obj.syms[idx][0]).removeprefix(".text.")


def code_ref(obj, rel):
    """Section and signed offset named by a PC32 field in code, whose addend is -4."""
    kind, sym, add = rel
    require(kind == unwind.R_PC32, "PC32 field")
    _, _, section, value, _ = obj.syms[sym]
    return section, value + add


def build(tmp, fixed):
    manifest = ROOT / "research/work-items/RE-010-node115-agent-set-insert-core/probe/Cargo.toml"
    vendor = "/home/ubuntu/hl/code_Mainnet/z_vendor"
    remap = [
        f"--remap-path-prefix={ROOT}/src/node115-risk-spot-hold-reserve/vendor={vendor}",
        f"--remap-path-prefix={ROOT}/src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0={vendor}/indexmap",
    ]
    def run(*args):
        subprocess.run(args, cwd=tmp, check=True, env=dict(os.environ, CARGO_ENCODED_RUSTFLAGS="\x1f".join(remap), CARGO_TARGET_DIR=str(tmp/"map")))
    run("cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j3", "--manifest-path", manifest)
    deps = tmp/"map/release/deps"
    lib, = deps.glob("libindexmap-*.rlib")
    for file in ("dual.rs", "ext.rs"):
        (tmp/file).write_bytes((HERE/file).read_bytes())
    run(*RUST, *FLAGS, "--crate-type=rlib", "--crate-name=ext", "ext.rs")
    common = [*RUST, *FLAGS, "--extern", "ext=libext.rlib", "--crate-name=cg", "dual.rs",
              "--extern", "indexmap="+str(lib), "-Ldependency="+str(deps)]
    if fixed:
        common.extend(["--cfg", "fixed_inputs"])
    run(*common, "--test", "-o", "unit")
    tests = subprocess.check_output(["./unit", "--quiet", "--test-threads=1"], cwd=tmp)
    require(b"3 passed; 0 failed" in tests, "gate tests")
    run(*common, "--crate-type=bin", "--emit=obj", "-Csave-temps")
    paths = sorted(tmp.glob("cg.cg.*.rcgu.o"))
    defs, gates = {}, {}
    prior = {r["va"]:r for r in json.loads((OLD/"records.json").read_text(encoding="utf-8"))["functions"]}
    for path in paths:
        obj = unwind.Object(path.read_bytes())
        for names, sec, at, size in obj.functions():
            for name in names:
                defs[name] = obj, path, sec, at, size
                if "class_gate_handler" not in name:
                    continue
                code = obj.body(sec, at, size)[0]
                gap = struct.unpack_from("<i", code, 47)[0]
                va = {0x14d8:0x52562e0, 0x968:0x52563e0}[gap]
                refs = prior[va]["refs"]
                require([(off,rel[0]) for off,rel in sorted(obj.relocations(sec).items())] ==
                        [(off,k) for off,k,_,_ in refs], "gate sites")
                expected = bytearray.fromhex(prior[va]["native"])
                for off,_,_,_ in refs:
                    expected[off:off+4] = bytes(4)
                require(code == expected and va not in gates, "gate input")
                gates[va] = child(obj, sec, 57)
    require(len(gates) == 2 and len(set(gates.values())) == 1, "shared get")
    selected = {GET:gates[0x52562e0]}
    script = (HERE/"layout.ld").read_text(encoding="utf-8")
    frames = {}
    for va,(token,n,key,refs) in FDE.items():
        name = selected[va]
        obj,path,sec,at,size = defs[name]
        require(key in name and not at and n == size, "compiler extent")
        require(obj.section_name(sec) == ".text."+name, "symbol section")
        frames[va] = obj.frame(sec, 0)
        script = script.replace(token, name)
        require(set(obj.relocations(sec)) == refs.keys(), "relocation count")
        for off, dest in refs.items():
            if dest in FDE:
                selected[dest] = child(obj, sec, off)
            elif dest in LOC:
                index, pos = code_ref(obj, obj.relocations(sec)[off])
                require(pos == -4 and len(obj.section(index)) == 24, "Location input")
                script = script.replace(LOC[dest][0], path.name+"("+obj.section_name(index)+")")
    (tmp/"probe.ld").write_text(script, encoding="utf-8")
    (tmp/"local.ver").write_text("{ local: *; };\n", encoding="utf-8")
    run(LLD, "-flavor", "gnu", "--gc-sections", "--emit-relocs", "--no-relax", "-shared",
        "--version-script=local.ver", "-Bsymbolic", "-T", "probe.ld", *[p.name for p in paths], "-o", "probe")
    return ELFFile(io.BytesIO((tmp/"probe").read_bytes())), frames, selected


def read(elf, va, n):
    sec, = [s for s in elf.iter_sections() if s["sh_flags"] & 2 and
            s["sh_addr"] <= va and va+n <= s["sh_addr"]+s["sh_size"]]
    pos = va-sec["sh_addr"]
    return sec.data()[pos:pos+n]


def verify(node, relative, folder, fixed):
    elf, frames, names = build(folder, fixed)
    result = dict(target=SHA, rows=[], locations=[], mutations=0)
    ptr, slots, sites = {}, {}, {}
    for name in (".rela.dyn", ".rela.lookup", ".rela.search"):
        sec = elf.get_section_by_name(name)
        symbols = elf.get_section(sec["sh_link"])
        for r in sec.iter_relocations():
            at, kind = r["r_offset"], r["r_info_type"]
            sym = symbols.get_symbol(r["r_info_sym"])
            if kind == 8:
                ptr[at] = r["r_addend"]
            elif kind == 6:
                slots[at] = sym.name
            elif name != ".rela.dyn":
                require(at not in sites and r["r_addend"] == -4, "duplicate site or addend")
                sites[at] = (kind, sym.name)
    for va,(_,suffix,line,col) in LOC.items():
        linked = read(elf, va, 24)
        start = node._offset(".data.rel.ro", va)
        native = node.data[start:start+24]
        require(linked == native and linked[:8] == bytes(8), "Location bytes")
        length, row, column = struct.unpack_from("<QII", linked, 8)
        path = read(elf, ptr[va], length)
        src = node._offset(".rodata", relative[va])
        require((row,column) == (line,col) and path.endswith(suffix), "Location coordinates")
        require(node.data[src:src+length] == path, "source path")
        result["locations"].append([va, native.hex(), ptr[va], relative[va], path.decode()])
    require(len({ptr[x] for x in LOC}) == len({relative[x] for x in LOC}) == 3, "path sharing")

    def count_controls(a, b):
        require(a == b, "bytes")
        for pos in range(len(a)):
            changed = bytearray(a)
            changed[pos] ^= 1
            require(changed != b, "mutation")
        result["mutations"] += len(a)

    syms = list(elf.get_section_by_name(".symtab").iter_symbols())
    for va,(_,n,_,refs) in FDE.items():
        sym, = [s for s in syms if s.name == names[va]]
        require((sym["st_value"], sym["st_size"]) == (va,n), "placed function")
        frame = node.frame(va)
        cause = unwind.cause(frames[va], frame)
        require(frame["range"] == n and cause in ("equal","padding"), "unwind "+cause)
        native, linked = node.body(va,n), read(elf,va,n)
        bindings, residual = [], []
        for off,dest in refs.items():
            at = va+off
            kind,symbol = sites.pop(at)
            placed = at+4+struct.unpack_from("<i", linked, off)[0]
            require(at+4+struct.unpack_from("<i",native,off)[0] == dest, "native reference")
            if dest in SLOTS:
                suffix, callee = SLOTS[dest]
                require(kind == 9 and symbol.endswith(suffix) and slots[placed] == symbol, "import")
                require(relative[dest] == callee and callee in node.fdes, "external FDE")
                if dest != placed:
                    residual.append(off)
            else:
                require(kind == (4 if dest in FDE else 2) and placed == dest, "local reference")
            bindings.append([off,kind,placed,dest])
        require(residual == {GET:[209], FIND:[299]}.get(va,[]), "residuals")
        diffs = [i for i in range(n) if native[i] != linked[i]]
        if fixed and va == WRITE:
            require(diffs == [35] and (native[35],linked[35]) == (251,248), "writer mismatch")
        else:
            def agrees(candidate):
                start = 0
                for off in residual:
                    if candidate[start:off] != linked[start:off]:
                        return False
                    if va+off+4+struct.unpack_from("<i",candidate,off)[0] != refs[off]:
                        return False
                    start = off+4
                return candidate[start:] == linked[start:]
            require(agrees(native), "qualified comparison")
            for i in range(n):
                bad = bytearray(native)
                bad[i] ^= 1
                require(not agrees(bad), "body mutation")
            result["mutations"] += n
        result["rows"].append(dict(va=va, n=n, raw=n-len(diffs), outside=None if fixed and va==WRITE else n-4*len(residual),
            fde=frame["fde"], unwind=cause, bindings=bindings, native=native.hex(), linked=linked.hex()))
    require(not sites, "unaccounted text sites")
    gap = HASH-GET-213
    count_controls(node.body(GET+213,gap),read(elf,GET+213,gap))
    result["alignment"] = read(elf,GET+213,gap).hex()
    return result


def main():
    node = unwind.load_target()
    require(hashlib.sha256(node.data).hexdigest() == SHA, "target")
    r = node.secs[".rela.dyn"]
    relative = {k:v for k,t,v in struct.iter_unpack("<QQq",node.data[r["offset"]:r["offset"]+r["size"]]) if t==8}
    for va in (0x52562e0,0x52563e0):
        op = node.body(va+56,5)
        require(op[0]==232 and va+61+struct.unpack_from("<i",op,1)[0]==GET,"incoming call")
    results = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as d:
            root = Path(d)
            variants = []
            for fixed in (False, True):
                folder = root / ("fixed" if fixed else "general")
                folder.mkdir()
                variants.append(verify(node, relative, folder, fixed))
            general, fixed = variants
            require(general["rows"][:-1] == fixed["rows"][:-1], "lookup changed")
            require(general["locations"] == fixed["locations"], "data changed")
            writer = general["rows"][-1]
            require(writer["va"] == WRITE and writer["raw"] == 471, "writer body")
            general["fixed_input_writer"] = fixed["rows"][-1]
            results.append(general)
    require(results[0] == results[1], "second build")
    result = results[0]
    data = json.dumps(result,indent=2)+"\n"
    path = HERE/"records-both-writers.json"
    if sys.argv[1:] == ["--write"]:
        path.write_text(data, encoding="utf-8")
    require(data == path.read_text(encoding="utf-8"), "records")
    print("RE-010 #3924 node #115", SHA)
    for row in result["rows"]:
        print(hex(row["va"]), row["n"], "raw", row["raw"], "outside", row["outside"], row["unwind"])
    print(result["mutations"], "mutations per build. Two builds. Five Locations. Fixed-input control differs only at writer +35.")


if __name__ == "__main__":
    main()
