"""RE-009 #3923. Resolve the executable-name initializer used by ABCI diagnostics. MIT."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
row = runpy.run_path(str(HERE.parent / "RE-004-node115-open-order-row/verify.py"))
worker = runpy.run_path(str(HERE.parent / "RE-009-node115-abci-round-return/verify.py"))
d = worker["d"]
VA, SIZE = 0x15689d0, 331
BUILD = ["rustc", "+1.95.0", "--edition=2024", "-Cllvm-args=-import-instr-limit=100",
         "-O", "-Clto=thin", "-Coverflow-checks=yes", "--emit=link", "-Csave-temps",
         "--crate-type=cdylib", "-Ccodegen-units=4", "probe.rs"]
# Independent role bindings from RE-001-node115-utils-two-word-fastpath/startup-initializer.
BIND = [(9, "11current_exe", 0x64e1288), (4, "drop_in_place$LT$std..io..error..Error", 0x1569f30),
        (9, "Components", 0x64e0938), (9, "9from_utf8", 0x64dfca8),
        (9, "_rjem_sdallocx", 0x64df4a0), (9, "12handle_error", 0x64df498),
        (9, "_rjem_malloc", 0x64df480), (9, "memcpy", 0x64df508),
        (9, "_rjem_sdallocx", 0x64df4a0), (4, "_Unwind_Resume", 0x63f0a50)]
SLOTS = {0x64e1288: 0x5c9a260, 0x64e0938: 0x5cab560, 0x64dfca8: 0x16815e0,
         0x64df4a0: 0x635de30, 0x64df498: 0x141e264, 0x64df480: 0x6355830,
         0x64df9f0: 0x5c87d50, 0x64f0190: VA}


def build(src):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        (root / "probe.rs").write_text(src)
        subprocess.run(BUILD, cwd=root, check=True)
        return [f.read_bytes() for f in sorted(root.glob("probe.probe*.rcgu.o"))]


def read(node, va, size):
    pos = node.offset(va)
    return node.blob[pos:pos+size]


def frames(node, objects, name):
    def split(buf, start):
        size, back = struct.unpack_from("<II", buf, start)
        cie = start + 4 - back
        n, = struct.unpack_from("<I", buf, cie)
        return buf[cie:cie+n+4], buf[start:start+size+4]

    section = ".text." + name
    table = ".gcc_except_table." + name
    obj, = [o for o in map(d.Object, objects) if section in o.data]
    pc, = [at for at, kind, sym, a in obj.relocations(".eh_frame")
           if (kind, sym, a) == (2, section, 0)]
    assert (pc+9, 2, table, 0) in list(obj.relocations(".eh_frame"))
    cie, src = split(obj.data[".eh_frame"], pc-8)
    stream = worker["p"].stream
    stream.START = VA
    addr = stream.native_frame(node)
    nc, linked = split(node.blob, node.offset(addr))
    assert cie[:19] == nc[:19] and cie[23:] == nc[23:] and cie[9:14] == b"zPLR\0"
    assert struct.unpack_from("<iIBi", src, 8) == (0, SIZE, 4, 0)
    assert struct.unpack_from("<i", linked, 8)[0] + addr + 8 == VA
    assert src[12:17] == linked[12:17] and src[21:] == linked[21:] + bytes(4)
    lsda = addr+17+struct.unpack_from("<i", linked, 17)[0]
    raw = obj.data[table]
    assert raw == read(node, lsda, len(raw)) == bytes.fromhex("ffff010e007f00007f7cad0200fb015000000000")
    return dict(address=hex(addr), object_cie=cie.hex(), native_cie=nc.hex(),
                object_fde=src.hex(), native_fde=linked.hex(), lsda=hex(lsda), table=raw.hex())


def links(node, path):
    for slot, dest in SLOTS.items():
        assert node.relative()[slot] == dest
    assert read(node, 0x63f0a50, 6) == b"\xff\x25" + struct.pack("<i", 0x64ee178-0x63f0a56)
    dynamic = {}
    with path.open("rb") as f:
        elf = ELFFile(f)
        for section, slot, kind, name in [(".rela.dyn", 0x64df508, 6, "memcpy"),
                                           (".rela.plt", 0x64ee178, 7, "_Unwind_Resume")]:
            rela = elf.get_section_by_name(section)
            sym = elf.get_section(rela["sh_link"])
            for r in rela.iter_relocations():
                if r["r_offset"] == slot:
                    assert r["r_info_type"] == kind and sym.get_symbol(r["r_info_sym"]).name == name
                    dynamic[hex(slot)] = name
                    break
            else:
                raise ValueError(name)
    assert node.exact_fde(0x22ed900) == (0x22ed900, 0x22ed900+2125)
    code = d.decode(read(node, 0x22ed900, 2125), 0x22ed900)
    anchors = {}
    for pc, slot in [(0x22edebf, 0x64f01a8), (0x22edecd, 0x64f0198),
                     (0x22ee033, 0x64f0190), (0x22ee049, 0x64f01a8), (0x22ee068, 0x64df9f0)]:
        i = code[pc]
        assert pc+i.size+struct.unpack("<i", i.bytes[-4:])[0] == slot
    for pc, dest in [(0x22edec7, 0x22ee033), (0x22ee06e, 0x22edecd)]:
        assert code[pc].op_str == hex(dest)
    for pc, i in code.items():
        if 0x22edebf <= pc < 0x22ededc or 0x22ee033 <= pc < 0x22ee073:
            anchors[hex(pc)] = [i.bytes.hex(), i.mnemonic, i.op_str]
    return dict(relative={hex(k): hex(v) for k, v in SLOTS.items()}, imports=dynamic,
                caller=anchors, worker_lsda=worker["call_sites"](node))


def compare(node, objects):
    assert node.exact_fde(VA) == (VA, VA + SIZE)
    code, name, rel = row["extract"](objects, "4name17h", SIZE, BIND)
    target = read(node, VA, SIZE)
    metrics = row["validate"](code, target, VA, rel)
    for i in range(SIZE):
        bad = bytearray(target)
        bad[i] ^= 1
        try:
            row["validate"](code, bad, VA, rel)
        except ValueError:
            continue
        raise ValueError(f"surviving corruption {i}")
    placed = bytearray(code)
    for r in rel:
        at = r["offset"]
        struct.pack_into("<i", placed, at, int(r["target_va"], 16) - VA - at - 4)
    assert placed == target
    candidates = [pc for pc in node.starts if node.fde_ends[pc] == pc + SIZE]
    matches = [pc for pc in candidates
               if d.compare(code, read(node, pc, SIZE), rel)["relocation_qualified"]]
    assert matches == [VA]
    return dict(start=VA, end=VA+SIZE, symbol=name, source_offset=0, source_length=SIZE,
                source_body_sha256=d.digest(code), target_body_sha256=d.digest(target),
                target_hex=target.hex(), relocations=rel, comparison=metrics,
                unwind=frames(node, objects, name), candidates=len(candidates)), code


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = d.read_target(args.target.read_bytes())
    print("RE-009 #3923 node #115 Linux x86-64", d.SHA, "Capstone", capstone.__version__)
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    assert "release: 1.95.0\n" in version and "host: x86_64-unknown-linux-gnu\n" in version
    print(version.strip())
    print(*BUILD)
    source = (HERE / "probe.rs").read_text()
    record, code = compare(node, build(source))
    assert (record, code) == compare(node, build(source))
    other = build(source.replace(".map_or_else(String::new, str::to_owned)", ".map(str::to_owned).unwrap_or_default()"))
    wrong, _, fields = row["extract"](other, "4name17h", SIZE, BIND)
    diff = d.compare(wrong, read(node, VA, SIZE), fields)
    assert not diff["relocation_qualified"]
    print(record["comparison"], record["unwind"])
    print("same size FDEs", record["candidates"], "1 qualified, 331/331 bit flips rejected")
    print("map then default", diff)
    result = dict(target_sha256=d.SHA, source_sha256=d.digest(source.encode()), build=BUILD,
                  records=[record], alternate=diff, links=links(node, args.target))
    for name, data in [("body.bin", code), ("compiled.json", (json.dumps(result, indent=2, sort_keys=True)+"\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data, name


if __name__ == "__main__":
    main()
