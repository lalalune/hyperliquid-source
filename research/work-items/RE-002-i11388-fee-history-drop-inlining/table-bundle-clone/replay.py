"""MIT. Static comparison only. Run from repository root."""
import contextlib
import hashlib
import io
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    p = runpy.run_path(str(here.parent / "error-dispatch/replay.py"))
print(log.getvalue().splitlines()[0])
start = 0x232ae70
frame = p["frame"](0x10f8fb4, start, 507, 0x2108b8)
lookup = p["frame"](0x1169384, 0x2a06530, 471, 0x24e7d8)
p["show"](lookup, 0x2a06544, 0x2a06551)
assert lookup[0x2a0654c].operands[0].imm == start
p["show"](frame)
target = p["read"](start, 507)
sha = lambda b: hashlib.sha256(b).hexdigest()
harness = Path("research/work-items/RE-008-node115-three-table-drop/harness")
for name in ["Cargo.lock", "Cargo.toml", "up/Cargo.toml", "up/src/lib.rs"]:
    print(name, sha((harness / name).read_bytes()))
print(subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip())


def build(ws, source):
    (ws / "src/lib.rs").write_text(source, encoding="utf-8")
    env = dict(os.environ, RUSTFLAGS="-Csave-temps", CARGO_TARGET_DIR=str(ws / "target"))
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    triple = "x86_64-unknown-linux-gnu"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--target", triple, "-j4"], cwd=ws, env=env, check=True)
    found = []
    for path in (ws / "target" / triple / "release/deps").glob("three_table*.rcgu.o"):
        e = ELFFile(io.BytesIO(path.read_bytes()))
        section = e.get_section_by_name(".text.duplicate")
        if section is None:
            continue
        symtab = e.get_section_by_name(".symtab")
        symbol, = symtab.get_symbol_by_name("duplicate")
        assert symbol["st_value"] == 0 and symbol["st_size"] == len(section.data())
        rels = []
        for r in e.get_section_by_name(".rela.text.duplicate").iter_relocations():
            s = symtab.get_symbol(r["r_info_sym"])
            name = s.name or e.get_section(s["st_shndx"]).name
            rels.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
        found.append((section.data(), rels, e.get_section_by_name(".gcc_except_table.duplicate").data()))
    result, = found
    print("build", len(result[0]), sha(result[0]), len(result[1]), sha(result[2]))
    return result


def compile_probe():
    src = (here / "bundle.rs").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        ws = Path(tmp).resolve() / "build/harness"
        shutil.copytree(harness, ws, ignore=shutil.ignore_patterns("target"))
        first = build(ws, src)
        other = build(ws, src.replace("Vec<u8>", "Vec<u16>"))
        assert other[:2] != first[:2]
        print("rejected Vec<u16>")
        assert first == build(ws, src)
        return first


imports = {a: (t, v) for a, t, v in struct.iter_unpack(
    "<QQq", p["elf"].get_section_by_name(".rela.dyn").data())}
edges = [("_rjem_malloc", 0x64df480, 0x6355830), ("memcpy", 0x64df508, 0)] * 3
edges += [("raw_vec12handle_error", 0x64df498, 0x141e264)] * 3
edges += [("drop_in_place$LT$three_table_drop..Entry", 0x22fc9b0, None)] * 2
edges += [("_Unwind_Resume", 0x63f0a50, None), ("panic_in_cleanup", 0x64df4c0, 0x1680cab)]


def moves(code, verbose):
    # Symbolic byte provenance for the straight-line output stores. The
    # stack temporary and the returned aggregate occupy disjoint storage.
    regs, out = {}, {}
    pos = start + 0x14d
    for ins in p["decoder"].disasm(code[0x14d:0x18d], pos):
        assert ins.address == pos and ins.mnemonic in ("mov", "movups")
        dst, src = ins.operands
        n = src.size
        assert n == dst.size and n in (8,16)
        if verbose:
            print(hex(pos), ins.bytes.hex(), ins.mnemonic, ins.op_str)
        if src.type == 3:
            assert not src.mem.index and not src.mem.segment and ins.reg_name(src.mem.base) == "rsp"
            assert dst.type == 1 and ins.reg_name(dst.reg) in ("rdx","xmm0","xmm1")
            regs[dst.reg] = list(range(src.mem.disp, src.mem.disp+n))
        else:
            assert src.type == 1 and dst.type == 3
            assert not dst.mem.index and not dst.mem.segment and ins.reg_name(dst.mem.base) == "rbx"
            name = ins.reg_name(src.reg)
            data = [name + str(i) for i in range(n)] if name in ("r12","r15") else regs[src.reg]
            assert len(data) == n
            for j, val in enumerate(data, dst.mem.disp):
                assert j not in out
                out[j] = val
        pos += ins.size
    assert pos == start + 0x18d and set(out) == set(range(104))
    return [out[i] for i in range(104)]


def check(raw, rels, actual, verbose=False):
    assert len(raw) == len(actual) == 507 and len(rels) == len(edges)
    fields = set()
    for (off, kind, addend, name), (token, dest, value) in zip(rels, edges):
        assert token in name and addend == -4 and raw[off:off+4] == bytes(4)
        assert kind == (4 if value is None else 9)
        opcode = b"\xe8" if kind == 4 else b"\xff\x15"
        assert raw[off-len(opcode):off] == opcode
        assert frame[start+off-len(opcode)].size == len(opcode)+4
        address = start + off + 4 + struct.unpack_from("<i", actual, off)[0]
        assert address == dest
        if value is not None:
            assert imports[address] == (8 if value else (7 << 32) | 6, value)
            if not value:
                assert p["elf"].get_section_by_name(".dynsym").get_symbol(7).name == name
        if verbose:
            print(hex(off), kind, addend, name, hex(address), value)
        fields.update(range(off, off+4))
    diff = [i for i, (a,b) in enumerate(zip(raw, actual)) if a != b]
    if verbose:
        print("raw equal", len(raw)-len(diff), "different offsets", diff)
    stores = set(range(0x14d, 0x18d))
    assert len(fields) == 52 and not fields & stores and set(diff) <= fields | stores
    assert len(set(diff) - fields) == 62
    expected = list(range(80)) + [reg+str(i) for reg in ("r15","r12","r15") for i in range(8)]
    assert moves(raw, verbose) == moves(actual, False) == expected
    if verbose:
        print("output provenance", expected)


if __name__ == "__main__":
    raw, rels, lsda = compile_probe()
    print("unlinked", raw.hex())
    print("exception section", lsda.hex())
    check(raw, rels, target, True)
    for pos in [i for i in range(len(target)) if not 0x14d <= i < 0x18d] + [0x151, 0x155, 0x15e, 0x173]:
        corrupt = bytearray(target)
        corrupt[pos] ^= 1
        try:
            check(raw, rels, corrupt)
        except AssertionError:
            continue
        raise ValueError(pos)
    for i in range(len(rels)):
        p["reject"]("missing relocation " + str(i), check, raw, rels[:i]+rels[i+1:], target)
    print("PASS 393/455 literal bytes, 13/13 edges, 104/104 store bytes, 447/447 mutations rejected")
