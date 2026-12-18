"""RE-002 #3929. Static comparison of REVM analyze_legacy on Linux x86-64 node #115."""
import argparse
from hashlib import sha256
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Run without -O")

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
SOURCES = {
    "revm-bytecode": "e33493cf6d996e9242db4f2002caef48ec9aa8c4f3fff3b18aed10ef3942eec7",
    "revm-primitives": "66f39151a31afe93d97f7ac894dd9dcc989368d5ccba19ce079bfc1d73b77452",
}
LIBS = ("alloy_primitives", "once_cell", "serde", "bitvec", "tikv_jemallocator")


def build(args):
    out = args.target_dir
    out.mkdir(parents=True)
    libs = {k: getattr(args, k).resolve() for k in LIBS}
    deps, = {p.parent for p in libs.values()}
    assert all(p.name.startswith(f"lib{k}-") for k, p in libs.items())
    probe = HERE/"probe.rs"
    vt.get(probe, "ac5d0021986da04830550be5f44d7b76cd96a78bf7db367340f7b6ed8ecce743")
    capture = vt.get(HERE/"capture.py", "4e0a8dfcabbc47a93581c9a32e07ec1d4b8eb50eb14a78e8e889824d03d73802")
    assert subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == "rustc 1.95.0 (59807616e 2026-04-14)"
    with tempfile.TemporaryDirectory(dir=out) as temp:
        root = Path(temp)
        for name, check in SOURCES.items():
            package = args.cache/f"{name}-41.0.0.crate"
            with tarfile.open(fileobj=io.BytesIO(vt.get(package, check)), mode="r:gz") as arc:
                arc.extractall(root, filter="data")
        linker = root/"capture.py"
        linker.write_bytes(capture)
        linker.chmod(0o700)
        flags = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
                 "-L", f"dependency={deps}", "-L", f"dependency={deps.parents[2]/'release/deps'}",
                 "-L", f"dependency={root}", "--out-dir", str(root)]
        lib = [*flags, f"--remap-path-prefix={root}=crates", "--cfg", 'feature="std"', "--cfg", 'feature="serde"', "-Clinker-plugin-lto",
               "--crate-type", "lib", "--extern", f"serde={libs['serde']}"]
        subprocess.run([*lib, "--crate-name", "revm_primitives", "--extern", f"once_cell={libs['once_cell']}",
                        "--extern", f"alloy_primitives={libs['alloy_primitives']}",
                        root/"revm-primitives-41.0.0/src/lib.rs"], check=True)
        for units in (1, 4, 2):
            subprocess.run([*lib, f"-Ccodegen-units={units}", "--crate-name", "revm_bytecode",
                            "--extern", f"primitives={root/'librevm_primitives.rlib'}",
                            "--extern", f"bitvec={libs['bitvec']}", root/"revm-bytecode-41.0.0/src/lib.rs"], check=True)
            subprocess.run([*flags, "--crate-name", "legacy", "-Clto=thin", f"-Clinker={linker}",
                            "--extern", f"revm_bytecode={root/'librevm_bytecode.rlib'}",
                            "--extern", f"tikv_jemallocator={libs['tikv_jemallocator']}", probe],
                           env=dict(os.environ, ANALYSIS_OBJECT=str(out/f"cgu{units}.o")), check=True)
        shutil.move(root/"legacy", out/"legacy")


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--wave2", type=Path, required=True)
    parser.add_argument("--wave6", type=Path, required=True)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--strict-local", action="store_true")
    for key in LIBS:
        parser.add_argument("--"+key.replace("_", "-"), required=True, type=Path)
    args = parser.parse_args()
    args.target_dir = args.target_dir.resolve()
    if args.build:
        build(args)
    return args


def module(name, path, digest):
    assert sha256(path.read_bytes()).hexdigest() == digest, path
    spec = importlib.util.spec_from_file_location(name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


vt = module("vtables", ITEMS/"RE-002-node115-tokio-error-vtables/compare.py",
            "ec6678576e635266a696e61f50b971d788af380287a4912d7ca3d9714bc52936")


def matches(s):
    return s["st_info"]["type"] == "STT_FUNC" and "14analyze_legacy" in s.name and s["st_size"]>0


def inspect(path,version):
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    symbols = elf.get_section_by_name(".symtab")
    sym, = [s for s in symbols.iter_symbols()if matches(s)]
    sections = dict(enumerate(elf.iter_sections()))
    sec = sections[sym["st_shndx"]]
    raw = sec.data()
    assert len(raw)==sym["st_size"] and sym["st_value"]==0
    def ref(r):
        s = symbols.get_symbol(r["r_info_sym"])
        return sections.get(s["st_shndx"]),s["st_value"]+r["r_addend"]
    refs = []
    fields = []
    for r in elf.get_section_by_name(".rela"+sec.name).iter_relocations():
        off,kind,add = r["r_offset"],r["r_info_type"],r["r_addend"]
        assert raw[off:off+4]==bytes(4)
        q,index = ref(r)
        name = symbols.get_symbol(r["r_info_sym"]).name or q.name
        fields.append(dict(offset=off,kind=kind,addend=add,width=4,symbol=name))
        if q is None or kind!=2 or q["sh_size"]!=24 or not q.name.startswith(".data.rel.ro."):
            continue
        meta = elf.get_section_by_name(".rela"+q.name)
        if not meta or meta.num_relocations()!=1:
            continue
        z, = meta.iter_relocations()
        file,k = ref(z)
        n,line,col = struct.unpack("<QII",q.data()[8:])
        if file is None or n>=400:
            continue
        if file.data()[k:k+n].endswith(f"revm-bytecode-{version}/src/legacy/analysis.rs".encode()):
            assert index==-4 and z["r_info_type"]==1 and z["r_offset"]==0
            refs.append([off,line,col])
    return sym.name,raw,fields,refs


def locations(e, u, suffix):
    text = e.body(u)
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    sites = []
    for op in md.disasm(text,u):
        if op.mnemonic!="lea" or op.operands[1].mem.base!=capstone.x86.X86_REG_RIP:
            continue
        loc = op.address+op.size+op.operands[1].mem.disp
        if loc not in e.rel or not e.dr["sh_addr"]<=loc<=e.dr["sh_addr"]+e.dr["sh_size"]-24:
            continue
        n,line,col = struct.unpack("<QII",e.read(e.dr,loc+8,16))
        src = e.rel[loc]
        if not 0<n<300 or not e.ro["sh_addr"]<=src<=e.ro["sh_addr"]+e.ro["sh_size"]-n:
            continue
        if not e.read(e.ro,src,n).endswith(suffix.encode()):
            continue
        sites.append([op.address-u+3,line,col])
    return sites


def branch_checks(body, order):
    """Decode both branch paths from the real bytes. Observe any shorter path to the skip target."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    seq = {op.address: op for op in md.disasm(body, 0)}
    trace = []
    for cap in (0, 9):
        for pointer in (1, 0x1000):
            at = 0x4e5
            tested = []
            arg = None
            while at not in (0x4f5, 0x51e):
                op = seq[at]
                if op.mnemonic == "mov":
                    assert op.op_str == "rsi, qword ptr [rsp + 0x30]"
                    arg = cap
                    at += op.size
                    continue
                if op.mnemonic == "test":
                    assert op.op_str == "rsi, rsi" and arg == cap
                    tested.append("capacity")
                    zero = not arg
                else:
                    assert op.mnemonic == "cmp" and op.op_str == "r15, 1"
                    tested.append("pointer")
                    zero = pointer == 1
                jump = seq[at + op.size]
                assert jump.mnemonic == "je" and jump.operands[0].imm == 0x51e and len(tested) <= 2
                at = 0x51e if zero else jump.address + jump.size
            dealloc = at == 0x4f5
            assert dealloc == (cap != 0 and pointer != 1)
            assert tuple(tested) == order[:len(tested)]
            if dealloc:
                assert arg == cap and len(tested) == 2
            trace.append(dict(capacity=cap, pointer=pointer, tested=tested, deallocate=dealloc))
    assert seq[0x4f5].mnemonic == "mov" and seq[0x4f5].op_str == "rdi, r15"
    assert seq[0x4f8].mnemonic == "jmp" and seq[0x4f8].operands[0].imm == 0x516
    assert seq[0x516].mnemonic == "xor" and seq[0x516].op_str == "edx, edx"
    assert seq[0x518].mnemonic == "call" and seq[0x518].size == 6
    return trace


def branch_negatives(body, order):
    trace = branch_checks(body, order)
    for op in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(body, 0):
        if 0x4e5 <= op.address < 0x4f5 and op.mnemonic == "je":
            for p in range(op.address, op.address + op.size):
                control = bytearray(body)
                control[p] ^= 1
                try:
                    branch_checks(bytes(control), order)
                except AssertionError:
                    continue
                raise AssertionError(f"Accepted corrupt guard at {p}")
    return trace


def child_checks(src, at, dst, u):
    observations = []
    for off, expected, size, symbol in ((0x3fc, 0x5bde690, 142, "do_reserve_and_handle"),
                                        (0x426, 0x5bde690, 142, "do_reserve_and_handle"),
                                        (0x4d1, 0x161bbf0, 51, "bytes..bytes..Shared")):
        assert src.body(at)[off-1] == dst.body(u)[off-1] == 0xe8
        projected = field(src.body(at), at, off)
        observed = field(dst.body(u), u, off)
        assert observed == expected and any(symbol in s for s in src.names[projected])
        left, right = src.body(projected), dst.body(observed)
        assert len(left) == len(right) == size
        different = [i for i in range(size) if left[i] != right[i]]
        print(hex(off), symbol, hex(observed), size-len(different), "of", size, "linked")
        observations.append(dict(offset=off, symbol=symbol, target=observed, bytes=size,
                                 linked_sha256=vt.digest(left), target_sha256=vt.digest(right),
                                 differences=different))
    return observations


def field(body, u, p):
    return struct.unpack_from("<i", body, p)[0]+u+p+4


def evaluate(args):
    source_meta = {}
    for key in LIBS:
        path = getattr(args, key)
        source_meta[key] = dict(name=path.name, sha256=vt.digest(path.read_bytes()))
    for name, digest in SOURCES.items():
        vt.get(args.cache/f"{name}-41.0.0.crate", digest)
    target = vt.Image(Path("artifacts/node/115/hl-node"), vt.TARGET)
    u = 0x5bde030
    body = target.body(u)
    refs = locations(target, u, "z_vendor/revm-bytecode/src/legacy/analysis.rs")
    assert len(body) == 1346
    assert refs == [[544, 48, 9], [1134, 51, 9], [1143, 55, 45], [1163, 57, 23]]
    print("#115", hex(u), len(body), "bytes", vt.digest(body))
    controls, objects = {}, {}
    inputs = [
        ("wave2", args.wave2, "11.0.1", 1361, 39),
        ("wave6", args.wave6, "41.0.0", 1178, 33),
        ("cgu1", args.target_dir/"cgu1.o", "41.0.0", 1361, 39),
        ("cgu4", args.target_dir/"cgu4.o", "41.0.0", 1347, 36),
        ("cgu2", args.target_dir/"cgu2.o", "41.0.0", 1346, 36),
    ]
    for tag, obj, version, size, count in inputs:
        symbol, code, table, sites = inspect(obj, version)
        assert len(code) == size and len(table) == count
        assert (refs == sites) == (tag == "cgu2")
        print(tag, version, len(code), "bytes", len(table), "fields", sites)
        objects[tag] = dict(file=obj.name, symbol=symbol, sha256=vt.digest(obj.read_bytes()), fields=table)
        controls[tag] = dict(compiler_sha256=vt.digest(code), bytes=len(code), fields=len(table),
                             version=version, references=sites)
    assert controls["wave2"]["compiler_sha256"] == controls["cgu1"]["compiler_sha256"]
    assert [[p, line+2, column] for p, line, column in controls["wave2"]["references"]] == controls["cgu1"]["references"]

    exe = vt.Image(args.target_dir/"legacy")
    addr, = [p for p, names in exe.names.items() if symbol in names]
    linked = exe.body(addr)
    assert locations(exe, addr, "revm-bytecode-41.0.0/src/legacy/analysis.rs") == refs
    fields = vt.bare(table)
    assert {f["kind"] for f in fields} == {2, 4, 9}
    occupied = {j for f in fields for j in range(f["offset"], f["offset"]+4)}
    assert len(occupied) == 144 and all(code[p] == linked[p] for p in range(len(body)) if p not in occupied)
    compiler = vt.compare(code, body, fields)
    local = vt.compare(linked, body, fields)
    residual = [i for i in range(0x4e5, 0x4f3) if i != 0x4ed]
    for result in (compiler, local):
        assert not result["raw_equal"] and not result["relocation_qualified"]
        assert result["non_relocation_difference_offsets"] == residual
    print("Outside 36 fields", compiler["equal_non_relocation_bytes"], "of", compiler["non_relocation_bytes"])
    print("Compiler", compiler["raw_equal_bytes"], "linked", local["raw_equal_bytes"], "of", len(body))
    print("Residual offsets", residual)
    assert [f["symbol"] for f in table if f["offset"] == 0x51a] == ["_rjem_sdallocx"]
    assert [f["symbol"] for f in table if f["offset"] == 0x4bc] == ["_rjem_sdallocx"]
    assert field(body, u, 0x51a) == field(body, u, 0x4bc)
    assert field(linked, addr, 0x51a) == field(linked, addr, 0x4bc)
    native = branch_negatives(body, ("capacity", "pointer"))
    probe = branch_negatives(code, ("pointer", "capacity"))
    assert probe == branch_checks(linked, ("pointer", "capacity"))
    assert [r["deallocate"] for r in native] == [r["deallocate"] for r in probe]
    print("Four branch combinations agree. Eight branch mutations rejected. Guard order differs")
    for i in range(len(fields)):
        reduced = vt.compare(code, body, fields[:i]+fields[i+1:])
        assert set(reduced["non_relocation_difference_offsets"]) > set(residual)
    for p in set(range(len(body))) - occupied - set(residual):
        changed = bytearray(code)
        changed[p] ^= 1
        trial = vt.compare(changed, body, fields)
        assert set(trial["non_relocation_difference_offsets"]) == set(residual) | {p}
    print("Verified 36 field omissions and 1189 matching literal flips")
    children = child_checks(exe, addr, target, u)
    proof = dict(target_sha256=target.sha, start=u, end=target.frames[u], target_body_sha256=vt.digest(body),
                 controls=controls, compiler=compiler, ordinary_fields=fields, target_locations=refs,
                 source_guards=probe, target_guards=native, archives=SOURCES)
    metadata = dict(rlibs=source_meta, objects=objects, executable_sha256=exe.sha, start=addr,
                    linked_body_sha256=vt.digest(linked), comparison=local, children=children)
    print("No exact body or helper credit")
    return {"records.json":proof,"local.json":metadata,"unlinked.bin":code,"linked.bin":linked}


def main():
    args = arguments()
    for name, value in evaluate(args).items():
        if not isinstance(value, bytes):
            value = (json.dumps(value, sort_keys=True, separators=(",", ":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir/name).write_bytes(value)
        else:
            builds = {"local.json": "307b148898ba4cf23d137038813bbe4d0d8c4143c3c5093ec3d70083fd4d2760", "linked.bin": "74c72b87a8898d49d065fd67fb441cf90f6536d2ba4d378843b6a916280b1680"}
            if name in builds:
                data = vt.get(HERE/name, builds[name])
                if args.strict_local:
                    assert value == data, name
            else:
                assert (HERE/name).read_bytes() == value, name
        print(name, vt.digest(value))


if __name__ == "__main__":
    main()
