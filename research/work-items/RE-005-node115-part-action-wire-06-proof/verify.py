"""Run from the checkout root with Python 3, capstone and pyelftools."""
import hashlib
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
import re015_signed_action_rmp_115 as r

if not __debug__:
    raise RuntimeError("assertions required")

sha = lambda b: hashlib.sha256(b).hexdigest()
image = r.Image(Path("artifacts/node/115/hl-node").read_bytes())
assert sha(image.data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3912 #115", sha(image.data), "capstone", cs.__version__)
base, caller, reserve = 0x2459ba0, 0x241d410, 0x231e050
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
rows = r.fde_rows(image, [base, caller, reserve, r.sa_U64])
for a, b in sorted(rows.values()):
    print("FDE", hex(a), hex(b), sha(image.code(a, b-a)))

def disasm(start):
    end = rows[start][1]
    ins = list(md.disasm(image.code(start, end-start), start))
    assert ins[-1].address + ins[-1].size == end
    return {i.address: i for i in ins}

parent = disasm(caller)
for i in parent.values():
    if 0x241d607 <= i.address <= 0x241d61a:
        print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())
assert parent[0x241d611].operands[0].imm == base
body = image.code(base, rows[base][1]-base)
ins = disasm(base)
pending, seen, calls = [base], set(), {}
while pending:
    a = pending.pop()
    if a in seen:
        continue
    seen.add(a)
    i = ins[a]
    if i.group(cs.CS_GRP_JUMP):
        pending.append(i.operands[0].imm)
    if i.mnemonic == "call":
        calls[a-base+1] = i.operands[0].imm
    if i.mnemonic not in ("jmp", "ret"):
        pending.append(a+i.size)
assert seen == set(ins) and len(body) == 243
assert calls == {0x5e: r.sa_U64, 0xa9: reserve, 0xdc: reserve}
print("CFG reachable", len(seen), "of", len(ins))
for i in ins.values():
    if i.mnemonic in ("call", "cmp", "jne", "add", "ret"):
        print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())

def compare_object(path):
    with path.open("rb") as f:
        elf = ELFFile(f)
        code = elf.get_section_by_name(".text.quorum")
        if code is None:
            return False
        raw = code.data()
        print("object", sha(raw), raw.hex())
        print("target", body.hex())
        rel = elf.get_section_by_name(".rela.text.quorum")
        syms = elf.get_section(rel["sh_link"])
        linked = bytearray(raw)
        assert rel.num_relocations() == len(calls)
        for entry in rel.iter_relocations():
            pos = entry["r_offset"]
            name = syms.get_symbol(entry["r_info_sym"]).name
            assert entry["r_info_type"] == 4 and entry["r_addend"] == -4
            assert raw[pos-1:pos+4] == b"\xe8\0\0\0\0"
            dest = calls[pos]
            if dest == reserve:
                assert "RawVecInner" in name and "do_reserve_and_handle" in name
            else:
                assert name == "uint"
            print("PLT32", hex(pos), name, hex(dest))
            struct.pack_into("<i", linked, pos, dest-4-(base+pos))
        assert len(raw) == len(body)
        diff = [(i, x, y) for i, (x, y) in enumerate(zip(body, linked)) if x != y]
        print("relocated differences (offset,target,rust)", diff)
        assert diff == [(0x6e, 0xc6, 0xce)]
        return True

src = Path("src/node115-governance-codec")
rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust+["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as d:
    tmp = Path(d)
    common = rust + ["--edition=2021", "-O", "--out-dir", d]
    subprocess.run(common+["--crate-name=codec", "--crate-type=rlib", src/"src/lib.rs"], check=True)
    probe = common + [src/"proof/quorum.rs", "--extern", f"codec={tmp}/libcodec.rlib"]
    subprocess.run(probe+["--cfg", "object_probe", "--crate-type=lib", "--emit=obj",
                          "-Ccodegen-units=16", "-Crelocation-model=static"], check=True)
    assert sum(compare_object(p) for p in tmp.glob("*.o")) == 1
    subprocess.run(probe, check=True)
    actual = subprocess.check_output([tmp/"quorum"])

def evaluate(m, mode, tag, previous):
    m.reset()
    r.sa_install(m, image)
    m.add_region(r.SER_AT, 32)
    status = m.add_region(r.OUT_AT, 24, previous)
    buf = m.add_region(r.BUF_AT, 32, b"abc")
    for k, word in enumerate([3, r.BUF_AT, 3]):
        m.store(r.SER_AT+8*k, 8, word)
    m.store(r.SER_AT+27, 1, mode)
    value = (1 << 64)-1-mode
    m.regs[7], m.regs[6], m.regs[2] = r.OUT_AT, r.SER_AT, value
    if tag != 2:
        def inject(cpu):
            assert cpu.regs[2] == value and cpu.regs[6] == r.SER_AT
            cpu.store(cpu.regs[7], 8, tag)
            cpu.store(cpu.regs[7]+8, 8, value)
        m.stubs[r.sa_U64] = inject
    m.run(base)
    n = m.load(r.SER_AT+16, 8)
    return bytes(status) + bytes([n]) + bytes(buf[:n])

machine = r.Machine(image)
expected = bytearray()
for mode in range(256):
    previous = struct.pack("<3Q", 85, 85, 85)
    for tag in (0, 2, 1, 2, 3, 2, (1 << 64)-1, 2):
        row = evaluate(machine, mode, tag, previous)
        assert actual[len(expected):len(expected)+len(row)] == row, (mode, tag)
        expected.extend(row)
        previous = row[:24]
assert actual == expected
print("2048 rows equal", len(actual), sha(actual))
site = 0x2459c09
assert image.code(site, 1) == b"\x02"
mutant = r.Machine(image, {site: 3})
bad = evaluate(mutant, 255, 2, before := struct.pack("<3Q", 85, 85, 85))
good = evaluate(machine, 255, 2, before)
assert bad[:8] != good[:8] and bad[24:] == good[24:]
print("cmp immediate 2->3", hex(site), "original", good.hex(), "mutant", bad.hex())
