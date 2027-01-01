"""Offline #115 revm-bytecode caller and legacy scan comparison. Run at repo root."""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP, X86_OP_MEM, X86_OP_IMM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")

packet = Path(__file__).resolve().parent
vendor = Path("src/node115-db/vendor").resolve()
crate = vendor / "revm-bytecode-41.0.0"
analysis = crate / "src/legacy/analysis.rs"
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def archives(old, new):
    for path, version, digest in [
        (old, "11.0.1", "d8b378c2653331fe60969d9745e802cd773d82a20d8aaced914dfcf26ab8f0d9"),
        (new, "41.0.0", "e33493cf6d996e9242db4f2002caef48ec9aa8c4f3fff3b18aed10ef3942eec7"),
    ]:
        assert sha(Path(path).read_bytes()) == digest
        with tarfile.open(path) as tar:
            files = {m.name.split("/", 1)[1]: tar.extractfile(m).read()
                     for m in tar if m.isfile()}
        print(version, digest, json.loads(files[".cargo_vcs_info.json"])["git"]["sha1"])
        assert files["src/bytecode/mod.rs"] == (crate / "src/bytecode/mod.rs").read_bytes()
        lines = files["src/legacy/analysis.rs"].splitlines()
        if version == "41.0.0":
            assert files == {str(p.relative_to(crate)): p.read_bytes()
                             for p in sorted(crate.rglob("*")) if p.is_file()}
            assert original[:28] == lines[:28] and original[30:] == lines[32:]
            print("local tree identical", len(files), "files")
        else:
            original = lines
        print("analysis", sha(files["src/legacy/analysis.rs"]),
              [i for i, s in enumerate(lines, 1)
               if any(x in s for x in (b"padding +=", b"Vec::with_capacity", b"padded.resize"))])


def build(d):
    (d / "src").mkdir()
    shutil.copy(packet / "probe.rs", d / "src/main.rs")
    (d / "Cargo.toml").write_text("""[package]
name="probe"
version="0.1.0"
edition="2021"
[dependencies]
bitvec="=1.1.1"
[profile.release]
overflow-checks=true
""")
    for name in "bitvec-1.1.1 funty-2.0.0 radium-0.7.0 tap-1.0.1 wyz-0.5.1".split():
        dest = d / "deps" / name
        shutil.copytree(vendor / name, dest)
        hashes = {str(p.relative_to(dest)): sha(p.read_bytes())
                  for p in sorted(dest.rglob("*")) if p.is_file()}
        (dest / ".cargo-checksum.json").write_text(json.dumps(dict(files=hashes, package=None)))
    subprocess.run(["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="local"',
                    "--config", 'source.local.directory="deps"', "build", "--release",
                    "--offline", "-j2", "-q"], cwd=d, check=True,
                   env=dict(os.environ, ANALYSIS_RS=str(analysis), CARGO_TARGET_DIR=str(d / "target")))
    return d / "target/release/probe"


def relative(elf):
    return {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_info"] == 8}


def at(elf, addr, size):
    elf.stream.seek(next(elf.address_offsets(addr, size)))
    return elf.stream.read(size)


def rip(ins):
    op = ins.operands[-1]
    assert op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP
    return ins.address + ins.size + op.mem.disp


def fde(addr, size, entry):
    # The shared zPLR CIE ends its augmentation with pcrel | sdata4.
    _, back, delta, length = struct.unpack("<IIiI", at(node, entry, 16))
    cie = entry + 4 - back
    assert cie == 0x103d604 and at(node, cie + 24, 1) == b"\x1b"
    assert (entry + 8 + delta, length) == (addr, size)
    body = at(node, addr, size)
    ins = {i.address: i for i in md.disasm(body, addr)}
    assert sum(i.size for i in ins.values()) == size
    for i in ins.values():
        if i.mnemonic.startswith("j") and i.operands[0].type == X86_OP_IMM:
            assert i.operands[0].imm in ins
    print("FDE", hex(entry), hex(addr), size, sha(body))
    return ins


def edge(ins, rel):
    assert ins.mnemonic == "call" and rip(ins) == 0x64e6d88
    assert rel[rip(ins)] == 0x5bde030


def compare_loop(code, start, cursor, base, pad):
    # Fixed register allocation mapping per build. Preserve operand widths.
    seq = []
    pc = start
    for _ in range(24):
        i = code[pc]
        pc += i.size
        ops = i.op_str.replace(cursor, "CUR").replace(base, "BASE")
        if i.mnemonic.startswith("j"):
            ops = {0: "advance", 7: "load", 24: "test", 26: "nonzero"}[pad[i.operands[0].imm]]
        seq.append((i.mnemonic, ops))
    return seq, b"".join(bytes(code[a].bytes) for a in sorted(code) if start <= a < pc)


def run_cases(exe):
    cases = [bytes([op]) + tail for op in range(256)
             for tail in (b"", b"\0", b"\x5b", b"\x5b"*33)]
    cases += [bytes([95+n]) + bytes([91])*k for n in range(1, 33) for k in range(n)]
    raw = subprocess.check_output([exe], input="".join(x.hex()+"\n" for x in cases).encode())
    for x, result in zip(cases, raw.decode().splitlines(), strict=True):
        # Lifted from signed cmovl, jump bitmap store and the two ADC paths.
        bits = bytearray((len(x)+7)//8)
        pos = last = 0
        while pos < len(x):
            prev, last = last, x[pos]
            if last == 0x5b:
                bits[pos >> 3] |= 1 << (pos & 7)
            pos += last-94 if 96 <= last <= 127 else 1
        extra = ((last or prev)+26) % 256 < 3
        assert result == bits.hex()+"|"+x.hex()+"00"*(pos-len(x)+bool(last)+extra)+"|"
    print("probe cases", len(cases), "unique", len(set(cases)), "stdout sha256", sha(raw))


if len(sys.argv) > 1:
    archives(*sys.argv[1:])
    sys.exit()

assert sha(analysis.read_bytes()) == "05ad65e5154bacf21cc9149e27f7515f2d59052c582280c4198f30c958626a56"
data = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node", sha(data))
node = ELFFile(io.BytesIO(data))
rel = relative(node)
for addr, entry in [(0x2977560, 0x115da4c), (0x4325cd0, 0x1299b00), (0x5468f60, 0x13524b8)]:
    caller = fde(addr, 421, entry)
    call = caller[addr + 60]
    edge(call, rel)
    print(hex(call.address), "->", hex(rip(call)), "->", hex(rel[rip(call)]))
bad = rel.copy()
bad[rip(call)] += 1
try:
    edge(call, bad)
except AssertionError:
    print("rejected corrupted RELATIVE addend +1")
else:
    raise AssertionError("accepted changed callee")

target = fde(0x5bde030, 1346, 0x13c8c78)
mod_path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/revm-bytecode/src/bytecode/mod.rs"
mod_addr = data.index(mod_path)
assert at(node, mod_addr, len(mod_path)) == mod_path
mod_locations = sorted(struct.unpack("<QII", at(node, s+8, 16)) for s, a in rel.items() if a == mod_addr)
assert mod_locations == [(71, 276, 54)]*3 + [(71, 342, 25)]*6
print("mod.rs", hex(mod_addr), mod_locations)
locations = []
for pc in (0x5bde24d, 0x5bde49b, 0x5bde4a4, 0x5bde4b8):
    slot = rip(target[pc])
    n, line, col = struct.unpack("<QII", at(node, slot+8, 16))
    assert at(node, rel[slot], n) == b"/home/ubuntu/hl/code_Mainnet/z_vendor/revm-bytecode/src/legacy/analysis.rs"
    locations.append((line, col))
    print(hex(pc), hex(slot), hex(rel[slot]), line, col)
assert locations == [(48, 9), (51, 9), (55, 45), (57, 23)]
for pc in (0x5bde4b0, 0x5bde4bf):
    assert rel[rip(target[pc])] == 0x1681da0
for pc, dest in [(0x5bde174, 0x5bde49b), (0x5bde189, 0x5bde4a4), (0x5bde2bd, 0x5bde4b8)]:
    assert target[pc].mnemonic == "jb" and target[pc].operands[0].imm == dest
assert target[0x5bde247].mnemonic == "jae" and target[0x5bde247].operands[0].imm == 0x5bde17a
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    exe = build(Path(tmp).resolve())
    probe = ELFFile(io.BytesIO(exe.read_bytes()))
    coords = []
    path_positions = set()
    for seg in probe.iter_segments():
        if seg["p_type"] == "PT_LOAD":
            offset = seg.data().find(os.fsencode(analysis))
            if offset >= 0:
                path_positions.add(seg["p_vaddr"] + offset)
    for slot, ptr in relative(probe).items():
        if ptr not in path_positions:
            continue
        if at(probe, ptr, len(str(analysis))) == os.fsencode(analysis):
            coords.append(struct.unpack("<II", at(probe, slot+16, 8)))
    print("probe coordinates", sorted(coords))
    assert set(locations[:3]) <= set(coords)
    sym, = [s for s in probe.get_section_by_name(".symtab").iter_symbols()
            if "14analyze_legacy" in s.name]
    start = sym["st_value"]
    code = {i.address: i for i in md.disasm(at(probe, start, sym["st_size"]), start)}
    keys = list(code)
    cmp_pc, = [a for a, i in code.items() if i.mnemonic == "cmp" and i.op_str == "al, 0x60"]
    loop = keys[keys.index(cmp_pc)-1]
    a, t = compare_loop(target, 0x5bde0e0, "rsi", "r13",
                        {0x5bde0e0: 0, 0x5bde0f7: 7, 0x5bde159: 24, 0x5bde162: 26})
    b, p = compare_loop(code, loop, "r9", "rbp",
                        {k: j for j, k in enumerate(keys[keys.index(loop):])})
    print("target loop", t.hex())
    print("probe loop ", p.hex())
    assert a == b and t != p
    print("mapped instructions", len(a), "raw lengths", len(t), len(p))
    # Compare both final-opcode and preceding-opcode padding arithmetic.
    for pc, reg, count in [(0x5bde167, "al", 5), (0x5bde233, "dil", 4)]:
        probe_pc, = [k for k, i in code.items() if i.mnemonic == "add" and i.op_str == reg+", 0x1a"]
        def arithmetic(block, begin, wide, low):
            seq = []
            for _ in range(count):
                i = block[begin]
                seq.append(i.mnemonic+" "+i.op_str.replace(wide, "PAD").replace(low, "PAD32"))
                begin += i.size
            return seq
        expected = arithmetic(target, pc, "rbp", "ebp")
        assert expected == arithmetic(code, probe_pc, "rbx", "ebx")
        print(hex(pc), expected)
    run_cases(exe)
