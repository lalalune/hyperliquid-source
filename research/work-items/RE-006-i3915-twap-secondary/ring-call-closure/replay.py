"""RE-006 #3915. Joint compiler comparison of live and secondary ring removal."""
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
import fde_extents

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "secondary.rs"
MAP = HERE.parents[1] / "RE-006-node115-priority-range/crate/mymap.rs"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Caller, removal and its six destination VAs in compiler field order.
ROWS = [
    (0x5a11970, 0x4ddcd70, 0x51d56a0, 0x57f4350, 0x580d190, 0x5b90180, 0x51e11e0),
    (0x5a11b80, 0x4ddbc50, 0x51d7f50, 0x57f4350, 0x580d190, 0x5b82600, 0x51e11e0),
    (0x5a10560, 0x4dde450, 0x51d5130, 0x57f36b0, 0x580c850, 0x5b80b40, 0x51e78c0),
    (0x5a10250, 0x4ddfa30, 0x51d5d20, 0x57f36b0, 0x580c850, 0x5b91300, 0x51e78c0),
]
MOVE = 0x64df568
FLAGS = ["rustc", "+1.95.0", "--edition", "2024", "--crate-type", "rlib",
         "-Ccodegen-units=256", "-Copt-level=3", "-Coverflow-checks=yes",
         "-Crelocation-model=pie", "-Csave-temps", "-Cllvm-args=-inline-threshold=250"]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build():
    functions = {}
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        for src in (SOURCE, MAP):
            shutil.copyfile(src, Path(tmp) / src.name)
        subprocess.run(FLAGS + ["secondary.rs"], cwd=tmp, check=True)
        for path in Path(tmp).glob("*.rcgu.o"):
            elf = ELFFile(io.BytesIO(path.read_bytes()))
            table = elf.get_section_by_name(".symtab")
            for symbol in table.iter_symbols():
                if symbol["st_info"]["type"] != "STT_FUNC" or not symbol["st_size"]:
                    continue
                if "drop_in_place" in symbol.name:
                    continue
                index = symbol["st_shndx"]
                sec = elf.get_section(index)
                rel = elf.get_section_by_name(".rela" + sec.name)
                fields = []
                if rel:
                    assert rel["sh_info"] == index
                    for r in rel.iter_relocations():
                        dest = table.get_symbol(r["r_info_sym"])
                        fields.append((r["r_offset"], r["r_info_type"], r["r_addend"], dest.name))
                assert symbol["st_value"] == 0 and symbol["st_size"] == sec.data_size
                assert symbol.name not in functions
                functions[symbol.name] = sec.data(), fields
    return functions


def main():
    assert __debug__
    data = Path("artifacts/node/115/hl-node").read_bytes()
    assert digest(data) == SHA
    assert digest(SOURCE.read_bytes()) == "b0ce42b379d3356566fc15cd98abcc8045ee927fcfa463355914c87cd31269f3"
    assert digest(MAP.read_bytes()) == "86c2eda5574898a23ebc4047c45fa02caeac51707c837ffedbcc4205dc2869a0"
    print(SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(FLAGS[:2] + ["--version"], text=True).strip())
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        shutil.copyfile(MAP, Path(tmp) / MAP.name)
        (Path(tmp) / "test.rs").write_bytes(SOURCE.read_bytes() + b"\n" + (HERE / "ring.rs").read_bytes())
        subprocess.run(FLAGS[:4] + ["--test", "test.rs", "-o", "tests"], cwd=tmp, check=True)
        subprocess.run(["./tests", "--test-threads=1"], cwd=tmp, check=True)
    functions = build()
    assert functions == build()
    elf = ELFFile(io.BytesIO(data))
    rel, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_offset"] == MOVE]
    assert rel["r_info_type"] == 6 and rel["r_addend"] == 0
    assert elf.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name == "memmove"
    plt = elf.get_section_by_name(".plt")
    pos = 0x63f0a50 - plt["sh_addr"]
    stub = plt.data()[pos:pos+6]
    assert stub[:2] == b"\xff\x25" and 0x63f0a56 + struct.unpack("<i", stub[2:])[0] == 0x64ee178
    jump, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64ee178]
    assert jump["r_info_type"] == 7 and elf.get_section_by_name(".dynsym").get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume"
    frames = {f["start"]: f for f in fde_extents.eh_frame_records(data)[1]}
    text = elf.get_section_by_name(".text")
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    report = dict(target=SHA, memmove=MOVE, edges=[], bodies={}, excluded={})

    def body(a):
        n = frames[a]["end"] - a
        off = a - text["sh_addr"]
        assert 0 <= off < off+n <= text["sh_size"]
        pos = text["sh_offset"] + off
        return data[pos:pos+n]

    def compare(a, name, targets, kind):
        raw, fields = functions[name]
        ref = body(a)
        assert len(raw) == len(ref) and len(fields) == len(targets)
        placed = bytearray(raw)
        for (i, typ, add, label), dest in zip(fields, targets, strict=True):
            assert typ == kind and add == -4 and raw[i:i+4] == bytes(4)
            if kind == 9:
                assert label == "memmove" and dest == MOVE
            else:
                assert raw[i-1] == 0xe8 and (dest in frames or dest == 0x63f0a50)
            struct.pack_into("<i", placed, i, dest + add - a - i)
        assert placed == ref
        for i in range(len(ref)):
            placed[i] ^= 1
            assert placed != ref
            placed[i] ^= 1
        for (i, *_), dest in zip(fields, targets, strict=True):
            wrong = bytearray(placed)
            struct.pack_into("<i", wrong, i, dest + 8 - 4 - a - i)
            assert wrong != ref
        diffs = [i for i, (x, y) in enumerate(zip(raw, ref)) if x != y]
        row = dict(symbol=name, frame=frames[a], raw=raw.hex(), target=ref.hex(),
                   fields=fields, destinations=targets, differences=diffs)
        assert report["bodies"].setdefault(hex(a), row) == row

    for caller, root, *targets in ROWS:
        targets.append(0x63f0a50)
        live = caller < 0x5a11000
        parent, = [s for s in functions if s == "take" or "9secondary17h" in s
                   if (s == "take") == live]
        sites = [432] if live else [107, 202]
        calls = {p+1-caller: int(arg, 16) for p, n, op, arg in cs.disasm_lite(body(caller), caller)
                 if op == "call" and n == 5}
        for site in sites:
            name, = [s for i, k, add, s in functions[parent][1] if (i, k, add) == (site, 4, -4)]
            assert "L1Map" in name and "6remove" in name and calls[site] == root
            report["edges"].append([caller, caller+site-1, body(caller)[site-1:site+4].hex(), root])
        fields = functions[name][1]
        for field, label in zip(fields, ["6remove", "binary_search_by", "wrap_copy",
                                         "from_iter", "dying_next", "_Unwind_Resume"], strict=True):
            assert label in field[3]
        compare(root, name, targets, 4)
        compare(targets[1], fields[1][3], [], 9)
        compare(targets[2], fields[2][3], [MOVE]*9, 9)
        for j in (0, 3, 4):
            src, rs = functions[fields[j][3]]
            dst = body(targets[j])
            delta = None if len(src) != len(dst) else sum(
                x != y and all(not i <= k < i+4 for i, *_ in rs)
                for k, (x, y) in enumerate(zip(src, dst)))
            report["excluded"][hex(targets[j])] = [len(src), len(dst), delta]
    for a, r in report["bodies"].items():
        n = len(r["raw"])//2
        print(a, "raw", n-len(r["differences"]), "placed", n, "of", n, "fields", len(r["fields"]))
    print("excluded [compiler, target, non-field delta]", report["excluded"])
    out = json.dumps(report, indent=2) + "\n"
    if sys.argv[1:] == ["--write"]:
        (HERE / "comparison.json").write_text(out, encoding="utf-8")
    assert (HERE / "comparison.json").read_text(encoding="utf-8") == out


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("requires enabled assertions")
    main()
