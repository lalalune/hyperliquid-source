"""Static String writer reconstruction. No probe or captured executable runs."""
from pathlib import Path
import json
import re
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.parent/"chrono-long-months/replay.py"))
sha = shared["sha"]
GOT = {"memcpy": 0x64df508, "fmt5write": 0x64df6f0, "_rjem_sdallocx": 0x64df4a0}
# Placement hypotheses in drop, str, char, fmt, reserve order.
GROUPS = [
    (0x150c570, 0x14fca90, 0x14fc980, 0x150bab0, 0x14cac50),
    (0x16dd300, 0x16d6960, 0x16d6850, 0x16d9790, 0x16e0cd0),
    (0x2df70d0, 0x2cefa50, 0x2cef940, 0x2dd34d0, 0x231e050),
    (0x44e1160, 0x43cd070, 0x43ccf60, 0x44dcd70, 0x43bd910),
    (0x474c650, 0x474c040, 0x474bf30, 0x474c630, 0x474e640),
    (0x4f32a80, 0x4eff4e0, 0x4eff3d0, 0x4f2cdb0, 0x5963a10),
]
METHODS = ["drop_in", "write_str", "write_char", "write_fmt"]


def run(*args):
    return subprocess.check_output(args, text=True)


def compile_object(tmp, deps):
    [jem] = deps.glob("libtikv_jemallocator-*.rlib")
    run("rustc", "-Copt-level=3", "-Ccodegen-units=16", "-Clto=thin", "-Csave-temps",
        "-Crelocation-model=pie", "-Coverflow-checks=yes", f"-Ldependency={deps}",
        "--extern", f"tikv_jemallocator={jem}", "--out-dir", tmp, HERE/"glue.rs")
    [obj] = [f for f in tmp.glob("glue.glue*.rcgu.o")
             if " T core::fmt::Write::write_fmt" in run("nm", "-C", f)]
    symbols = run("nm", "-SC", obj)
    assert all(name in symbols for name in ("drop_in_place<alloc::string::String>",
               "String as core::fmt::Write>::write_str", "String as core::fmt::Write>::write_char"))
    return obj, dict(object=sha(obj.read_bytes()), allocator=sha(jem.read_bytes()),
                     symbols=symbols, relocations=run("readelf", "-Wr", obj))


def link(obj, table, group):
    tmp = obj.parent
    [reserve] = re.findall(r" U (\S+reserve21do_reserve_and_handle\S+)", run("nm", obj))
    layout = list(zip(group[:4], METHODS, strict=True))
    script = "SECTIONS { . = 0x10000; .rodata : { *(.eh_frame) }\n"
    for va, name in sorted(layout):
        script += f".{name} {va:#x} : {{ *(.text.*{name}*) }}\n"
    script += f".table {table:#x} : {{ *(.data.rel.ro.*) }} }}"
    (tmp/"layout").write_text(script, encoding="utf-8")
    lld = Path(run("rustc", "--print", "sysroot").strip())/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    out = tmp/"linked.so"
    run(lld, "-flavor", "gnu", "-shared", "-Bsymbolic", "-T", tmp/"layout",
        f"--defsym={reserve}={group[4]:#x}", obj, "-o", out)
    raw = out.read_bytes()
    sections = shared["sections"](raw)

    def extract(name, address=None):
        va, off, size = sections["."+name]
        assert address is None or address == va
        return raw[off:off+size]

    rel = extract("rela.dyn")
    assert len(rel) == 7*24
    got = {}
    for line in run("readelf", "-Wr", out).splitlines():
        if "R_X86_64_GLOB_DAT" in line:
            [symbol] = [k for k in GOT if line.split()[4].endswith(k)]
            got[symbol] = int(line.split()[0], 16)
    assert got.keys() == GOT.keys()
    bodies = {}
    for va, name in layout:
        data = bytearray(extract(name, va))
        original = data.hex()
        # Re-evaluate only external GOTPCREL fields at the observed GOT layout.
        for pos, symbol in {"drop_in": [(16, "_rjem_sdallocx")], "write_str": [(46, "memcpy")],
                            "write_fmt": [(15, "fmt5write")]}.get(name, []):
            pc = va+pos+4
            assert pc+struct.unpack_from("<i", data, pos)[0] == got[symbol]
            struct.pack_into("<i", data, pos, GOT[symbol]-pc)
        bodies[name] = dict(start=hex(va), linked=original, placed=data.hex())
    return bodies, extract("table", table), rel[:96]


def main():
    c = shared["Comparison"]()
    rows = {int(l.split()[0], 16): l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    assert [c.relative[GOT[k]][1] for k in ("_rjem_sdallocx", "fmt5write")] == [0x635de30, 0x1680500]
    assert "00000000064df508  0000000700000006 R_X86_64_GLOB_DAT      0000000000000000 memcpy@GLIBC_2.14" in run(
        "readelf", "-Wr", "artifacts/node/115/hl-node")
    frac = json.loads((HERE.parent/"chrono-fraction-output/records.json").read_text(encoding="utf-8"))
    assert frac["node115"] == shared["SHA"]
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        obj, info = compile_object(Path(a), Path(sys.argv[1]))
        other, second = compile_object(Path(b), Path(sys.argv[1]))
        assert info == second
        for t, g in zip(frac["traces"], GROUPS, strict=True):
            for arm in t["arms"]:
                va, code = int(arm["start"], 16), bytes.fromhex(arm["code"])
                assert c.read(".text", va, len(code)) == code
                i = code.index(bytes.fromhex("4889e7488d35"))+6
                table = va+i+4+struct.unpack_from("<i", code, i)[0]
                assert hex(table) == arm["writer"] == t["arms"][0]["writer"]
            bodies, data, rel = link(obj, table, g)
            assert (bodies, data, rel) == link(other, table, g)
            for record in bodies.values():
                start = int(record["start"], 16)
                record["fde"] = rows[start]
                n = int(rows[start][1], 16)-start
                assert rows[start][3] == ".text" and c.read(".text", start, n).hex() == record["placed"]
            assert len(data) == 48 and data == c.read(".data.rel.ro", table, 48)
            c.compare(".rela.dyn", c.relative[table][0], rel)
            c.traces.append(dict(caller=t["fde"], table=hex(table), methods=bodies,
                                 reserve=rows[g[4]], table_bytes=data.hex()))
        _, same, wrong = link(obj, table, GROUPS[0])
        assert same == data and all(wrong[i:i+24] != rel[i:i+24] for i in range(0, 96, 24))
        c.finish(HERE, info, wrong)


if __name__ == "__main__":
    main()
