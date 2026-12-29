"""Relink core's slice failure functions with split GOT and string placements."""
from pathlib import Path
import json
import re
import runpy
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
writer = runpy.run_path(str(HERE.parent/"chrono-writer-relocations/replay.py"))
shared, run = writer["shared"], writer["run"]
# (destination VA, GOT slot if indirect)
CODE = {
    "16slice_error_fail": (0x16806c0, 0x64df670),
    "19slice_error_fail_rt": (0x16806d0, 0x64e1f00),
    "6option13unwrap_failed": (0x1680c10, 0x64df830),
    "9panic_fmt": (0x1680e80, 0x64df6b8),
    "fmtReNtB6_7Display3fmtB8_": (0x1687590, None),
    "5RangejENtNtB8_3fmt5Debug3fmtB8_": (0x16891d0, None),
    "impyNtB9_7Display3fmt": (0x1689420, 0x64e0a98),
    "fmtcNtB5_5Debug3fmt": (0x1689b70, 0x64e1840),
}
DATA = {120: 0x46e98d, 121: 0x44009e, 122: 0x44b92a,
        123: 0x44ab3c, 124: 0x44f39f, 125: 0x441088}


def build(tmp):
    _, info = writer["compile_object"](tmp, Path(sys.argv[1]))
    [obj] = tmp.glob("glue.core-*.rcgu.o")
    lld = Path(run("rustc", "--print", "sysroot").strip())/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    dump = run("objdump", "-dr", obj)
    symbols = run("readelf", "-Ws", obj).splitlines()
    offsets = {}
    for i in range(121, 126):
        [line] = [l for l in symbols if ".Lanon." in l and l.endswith("."+str(i))]
        offsets[i] = (int(line.split()[1], 16), int(line.split()[2]), line.split()[-1])
    result = dict(core=shared["sha"](obj.read_bytes()), allocator=info["allocator"],
                  symbols=offsets, functions=[], fields=[], links={})

    def link(base, pool):
        script = "SECTIONS { . = 0x10000; .meta : { *(.dynsym) }\n"
        script += f".pool {pool:#x} : {{ *(.rodata.str1.1) }}\n"
        script += ".mark 0x46e98d : { *(.rodata..Lanon.*.120) }\n"
        for k, (a, _) in CODE.items():
            script += f".f{a:x} {a:#x} : {{ *(.text.*{k}) }}\n"
        script += ".text : { *(.text*) }\n" + f".got {base:#x} : {{ *(.got) }} }}"
        (tmp/"script").write_text(script, encoding="utf-8")
        out = tmp/"slice.so"
        run(lld, "-flavor", "gnu", "-shared", "-O0", "-Bsymbolic", "--no-relax",
            "-z", "norelro", "-T", tmp/"script", obj, "-o", out)
        raw = out.read_bytes()
        h = shared["sections"](raw)
        def get(key):
            a, off, n = h[key]
            return raw[off:off+n]
        assert h[".got"][0] == base and h[".pool"][0] == pool
        assert h[".mark"][0] == DATA[120]
        assert all(h[f".f{a:x}"][0] == a for a, _ in CODE.values())
        return get

    base, pool = 0x6500000, 0x430000
    first = link(base, pool)
    records = first(".rela.dyn")
    for k, (dest, slot) in CODE.items():
        if not slot:
            continue
        [trial] = [s for s, t, a in struct.iter_unpack("<QQq", records)
                   if t == 8 and a == dest and base <= s < base+len(first(".got"))]
        origin = base+slot-trial
        image = link(origin, pool)
        j = slot-origin
        rec = struct.pack("<QQq", slot, 8, dest)
        assert rec in image(".rela.dyn") and rec not in records
        result["links"][k] = dict(base=origin, got=image(".got")[j:j+8].hex(),
                                 record=rec.hex(), trial=struct.pack("<QQq", trial, 8, dest).hex())
    strings = {120: first(".mark").hex()}
    for i, (off, size, _) in offsets.items():
        strings[i] = first(".pool")[off:off+size].hex()
        assert len(strings[i]) == size*2
    result["strings"] = strings
    for key in list(CODE)[:2]:
        [block] = [b for b in dump.split("Disassembly of section ") if b.splitlines()[0].endswith(key+":")]
        result["functions"].append(block)
        va = CODE[key][0]
        section = f".f{va:x}"
        body = bytearray(first(section))
        result[f"trial_{va:x}"] = body.hex()
        for pos, kind, sym in re.findall(r"([0-9a-f]+): R_X86_64_(\w+)\s+(\S+)-0x4\b", block):
            j = int(pos, 16)
            pc = va+j+4
            if kind == "GOTPCREL":
                [name] = [k for k in CODE if sym.endswith(k)]
                addr = CODE[name][1]
                linked = link(result["links"][name]["base"], pool)
            elif kind == "PC32" and sym.startswith(".Lanon."):
                [i] = [i for i, (_, _, s) in offsets.items() if s == sym]
                addr = DATA[i]
                linked = link(base, addr-offsets[i][0])
            elif kind == "PC32" and sym.startswith(".text."):
                [name] = [k for k in CODE if sym.endswith(k)]
                addr = CODE[name][0]
                linked = first
            else:
                assert kind == "PC32" and sym.endswith(".120")
                addr, linked = DATA[120], first
            word = linked(section)[j:j+4]
            assert pc+struct.unpack("<i", word)[0] == addr
            body[j:j+4] = word
            result["fields"].append([hex(pc-4), sym, word.hex(), hex(addr)])
        result[f"placed_{va:x}"] = body.hex()
    assert len(result["fields"]) == 29
    return result


def main():
    c = shared["Comparison"]()
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        info = build(Path(a))
        assert info == build(Path(b))
    rows = {int(l.split()[0], 16): l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    for va, _ in list(CODE.values())[:2]:
        body = bytes.fromhex(info[f"placed_{va:x}"])
        assert rows[va][2:4] == [str(len(body)), ".text"]
        assert info[f"trial_{va:x}"] != body.hex()
        assert c.read(".text", va, len(body)) == body
        c.traces.append(rows[va])
    for i, addr in DATA.items():
        c.compare(".rodata", addr, bytes.fromhex(info["strings"][i]))
    for key, r in info["links"].items():
        slot = CODE[key][1]
        va = c.relative[slot][0]
        assert c.read(".rela.dyn", va, 24).hex() == r["record"] != r["trial"]
        if key == "9panic_fmt":  # writer-failure-got owns this pair
            continue
        c.compare(".got", slot, bytes.fromhex(r["got"]))
        c.compare(".rela.dyn", va, bytes.fromhex(r["record"]))
    c.finish(HERE, info, bytes.fromhex(info["links"]["16slice_error_fail"]["trial"]))


if __name__ == "__main__":
    main()
