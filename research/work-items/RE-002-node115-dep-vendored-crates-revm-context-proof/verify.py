"""Offline #115 TxEnvBuilder placement and native result consumers."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
HERE = Path(__file__).resolve().parent
WORK = HERE.parent
TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WAVE = WORK / "RE-002-node115-thinlto-wave2-census"
LINK = WORK / "RE-002-node115-thinlto-external-slots-link"
BUILD = 0x5bdfa50
DROP = (BUILD + 1214 + 15) & ~15
digest = lambda data: hashlib.sha256(data).hexdigest()
assert digest(TARGET.read_bytes()) == SHA
print("node115", SHA)
elf = ELFFile(TARGET.open("rb"))
assert elf["e_machine"] == "EM_X86_64"
print(*elf.get_section_by_name(".comment").data().decode().split("\0")[:2])
text = elf.get_section_by_name(".text")
base = text["sh_addr"]
code = text.data()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(addr, n):
    elf.stream.seek(next(elf.address_offsets(addr, n)))
    data = elf.stream.read(n)
    assert len(data) == n
    return data


def load(path):
    return json.loads(path.read_text())


relative = {a: d for a, t, d in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
frames = []
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    row = line.split()
    frames.append(tuple(int(row[k], 16) for k in (0, 1, 4, 5)))


def frame(pc):
    (start, end, fde, cie), = [f for f in frames if f[0] <= pc < f[1]]
    back, delta, size = struct.unpack("<IiI", read(fde + 4, 12))
    assert (fde + 4 - back, fde + 8 + delta, size) == (cie, start, end - start)
    return start, end


inv = load(WORK / "RE-002-node115-vendor-inventory/inventory.json")
vendor, = [x for x in inv["vendored"] if x["directory"] == "revm-context"]
facts = load(WORK / "RE-002-build-provenance/provenance-115.json")["facts"]
fact, = [x for x in facts if x["key"] == "crate.z_vendor_dir"
         and x["value"]["dir"] == "revm-context"]
assert vendor["version_in_path"] is fact["value"]["version_in_path"] is None
ro = elf.get_section_by_name(".rodata")
prefix = b"/home/ubuntu/hl/code_Mainnet/"
paths = list(re.finditer(rb"z_vendor/revm-context/(src/[a-z/]+\.rs)", ro.data()))
assert len(paths) == fact["evidence"]["occurrences"] == 3
assert paths[0].start() + ro["sh_offset"] == int(fact["evidence"]["file_offset"], 16)
assert sorted(m[1].decode() for m in paths) == sorted(vendor["source_files"])
for m in paths:
    path = prefix + m[0]
    addr = ro["sh_addr"] + m.start() - len(prefix)
    assert read(addr, len(path)) == path
    locs = [struct.unpack("<QII", read(a + 8, 16))
            for a, d in relative.items() if d == addr]
    assert all(n == len(path) for n, _, _ in locs)
    print(m[1].decode(), hex(addr), len(locs), sorted(set(x[1:] for x in locs)))

bindings = load(LINK / "bindings.json")
symbols = {(k, name): va for k, name, va in bindings["bindings"]}
slot = symbols[9, "_rjem_sdallocx"]
assert relative[slot] == bindings["allocator"]["_rjem_sdallocx"] == 0x635de30
print("sdallocx", hex(slot), "->", hex(relative[slot]))


def place(buf, offset, dest, start):
    assert buf[offset:offset+4] == bytes(4)
    struct.pack_into("<i", buf, offset, dest - (start + offset + 4))


def compare(start, body):
    assert frame(start) == (start, start + len(body))
    target = read(start, len(body))
    if body != target:
        raise ValueError(f"body differs at {start:#x}")
    print(hex(start), len(body), digest(body), "raw equal")


with tempfile.TemporaryDirectory(dir="work") as tmp:
    obj = Path(tmp) / "drop.o"
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    subprocess.run(["rustc", "+1.95.0", "--crate-type", "lib", "-O", "--emit=obj",
                    str(HERE / "drop.rs"), "-o", str(obj)], check=True)
    probe = ELFFile(obj.open("rb"))
    drop = bytearray(probe.get_section_by_name(".text.release").data())
    rel = probe.get_section_by_name(".rela.text.release")
    syms = probe.get_section(rel["sh_link"])
    assert [r["r_offset"] for r in rel.iter_relocations()] == [32, 114]
    for r in rel.iter_relocations():
        assert syms.get_symbol(r["r_info_sym"]).name == "_rjem_sdallocx"
        assert (r["r_info_type"], r["r_addend"]) == (9, -4)
        place(drop, r["r_offset"], slot, DROP)
    compare(DROP, drop)

rec = load(WAVE / "census.json")["records"][667]
assert rec["start"] == BUILD and rec["candidate_versions"] == ["18.0.3"]
assert "TxEnvBuilder5build" in rec["symbol"]
off = rec["source_offset"]
body = bytearray((WAVE / "bodies.bin").read_bytes()[off:off+1214])
assert digest(body) == rec["source_body_sha256"]
ext, = [m["external"] for group in load(LINK / "external-symbols.json")
        for m in group["members"] if m["record"] == 1396]
fields = {r["offset"]: (r["kind"], r["addend"], r["width"]) for r in rec["relocations"]}
for pos, kind, name, add in ext:
    assert fields.pop(pos) == (kind, add, 4) and add == -4
    place(body, pos, symbols[kind, name], BUILD)
prior = load(LINK / "linked-comparison.json")["records"][695]
assert digest(body) == prior["source_body_sha256"]
old = read(BUILD, len(body))
assert [i for i, (x, y) in enumerate(zip(body, old)) if x != y] == [1065, 1136]
assert fields == {1065: (4, -4, 4), 1136: (4, -4, 4)}
for pos in fields:
    assert body[pos-1] == 0xe8
    place(body, pos, DROP, BUILD)
    print("call", hex(BUILD + pos - 1), "->", hex(DROP))
compare(BUILD, body)
bad = body.copy()
bad[1065] ^= 1
try:
    compare(BUILD, bad)
except ValueError:
    print("corrupt rel32 +1065 rejected")
else:
    raise AssertionError("mutated call accepted")


def rip(ins):
    assert ins.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return ins.address + ins.size + ins.disp


def decode(addr, count):
    return list(md.disasm(read(addr, 96), addr, count=count))


for pc, reg in [(0x5bdfe70, "rsp"), (0x5bdfeb8, "r14")]:
    arg, call = decode(pc, 2)
    assert arg.mnemonic == "lea" and arg.op_str == f"rdi, [{reg} + 0x90]"
    assert call.mnemonic == "call" and call.operands[0].imm == DROP

got, = [a for a, d in relative.items() if d == BUILD]
assert relative[0x64bf208] == 0x44732e
assert struct.unpack("<QII", read(0x64bf210, 16)) == (60, 93, 33)
assert relative[0x64bf200] == 0x5bdffd0
assert relative[0x64df6a0] == 0x1680c30
assert read(0x941db8, 43) == b"called `Result::unwrap()` on an `Err` value"
print("builder GOT", hex(got), "tx.rs:93:33 Debug slot -> 0x5bdffd0 unwrap -> 0x1680c30")
sites = []
for hit in re.finditer(b"\xff\x15", code):
    pc = base + hit.start()
    if pc + 6 + struct.unpack_from("<i", code, hit.start() + 2)[0] != got:
        continue
    start, end = frame(pc)
    seq = decode(pc, 6)
    assert [i.mnemonic for i in seq] == ["call", "movdqa", "pcmpeqb", "pmovmskb", "cmp", "je"]
    assert rip(seq[0]) == got and seq[1].op_str.startswith("xmm0, xmmword ptr [rsp + ")
    assert seq[2].op_str.startswith("xmm0, ") and read(rip(seq[2]), 16) == (2).to_bytes(16, "little")
    assert seq[3].op_str == "eax, xmm0" and seq[4].op_str == "eax, 0xffff"
    error = seq[-1].operands[0].imm
    arm = decode(error, 8)
    assert pc < error < arm[-1].address + arm[-1].size <= end
    assert [i.mnemonic for i in arm] == ["movzx", "mov", "lea", "lea", "lea", "lea", "mov", "call"]
    assert arm[0].op_str.startswith("eax, byte ptr [rsp + ") and arm[0].disp == seq[1].disp + 16
    assert arm[1].op_str.endswith("], al") and arm[1].disp == arm[5].disp
    assert [i.op_str.split(",")[0] for i in arm[2:6]] == ["rdi", "rcx", "r8", "rdx"]
    assert [rip(arm[k]) for k in (2, 3, 4, 7)] == [0x941db8, 0x64bf1e8, 0x64bf208, 0x64df6a0]
    assert arm[6].op_str == "esi, 0x2b"
    print(f"FDE {start:#x}..{end:#x} call {pc:#x} rsp+{seq[1].disp:#x} je {error:#x} unwrap {arm[-1].address:#x}")
    sites.append(start)
assert len(sites) == len(set(sites)) == 9
