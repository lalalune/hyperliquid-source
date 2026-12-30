"""RE-001 #3906. Static #115 caller decoding and source-only integration test."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

packet = Path(__file__).parent
base = "00efe93c37332eb1bddaae5e4ee298a6e3a2415a"
node = Path("artifacts/node/115/hl-node").read_bytes()


def sha(data):
    return hashlib.sha256(data).hexdigest()


assert sha(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("Linux x86-64 node #115", sha(node), flush=True)
elf = ELFFile(io.BytesIO(node))
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
relative = {a: c for a, b, c in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data()) if b == 8}


def read(va, size, section=".text"):
    sec = elf.get_section_by_name(section)
    offset = va - sec["sh_addr"]
    assert 0 <= offset <= sec["sh_size"] - size
    pos = sec["sh_offset"] + offset
    return node[pos:pos + size]


def fde(record, start, length):
    delta, size = struct.unpack("<iI", read(record + 8, 8, ".eh_frame"))
    assert (record + 8 + delta, size) == (start, length)
    ins = list(decoder.disasm(read(start, size), start))
    assert sum(i.size for i in ins) == size
    print(f"FDE {record:x} [{start:x},{start+size:x}) insns={len(ins)}", flush=True)
    return ins


def rip(i):
    assert i.reg_name(i.operands[-1].mem.base) == "rip"
    return i.address + i.size + i.disp


def direct(i):
    assert i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM
    return i.operands[0].imm


insert = 0x5bd51a0
body = read(insert, 1224)
archive = packet.parent / "RE-002-i3929-zforks-byte-matches-wave6"
record = json.loads((archive / "records.json").read_text())["records"][1]
source = (archive / "bodies.bin").read_bytes()[record["offset"]:][:1224]
assert sha(source) == record["source_body_sha256"] == "53f98dbb4d24b01e0798b986361fd30701dbee92e568b8fb5f0554dd0ba549dc"
assert sha(body) == record["target_body_sha256"] == "03a1f390174efc0444428d0dad75f2229f1f58ccb7696c17265b087577d3ab92"
diff = [i for i in range(len(body)) if source[i] != body[i]]
mask = {r["offset"] + n for r in record["relocations"] for n in range(r["width"])}
assert len(diff) == 59 and len(mask) == 72 and set(diff) <= mask
print("wave6 source", sha(source), "target", sha(body), flush=True)
print("raw differences (decimal)", *diff, flush=True)

code = {i.address: i for i in fde(0x13c8600, insert, 1224)}
for pc, dest in [(0x5bd51c2, 0x5bcf360), (0x5bd51f5, 0x5bd18f0),
                 (0x5bd560f, 0x5bd4ea0)]:
    assert direct(code[pc]) == dest
    print(f"{pc:x} call {dest:x}", flush=True)


def check(i, expected):
    actual = i.mnemonic + " " + i.op_str
    assert actual == expected, (hex(i.address), actual, expected)
    print(f"{i.address:x} {i.bytes.hex()} {actual}", flush=True)


# Block and Timestamp both advance the index on equality. Check branch
# destinations and row stride independently of the archived comparison.
for pc, instruction in [
    (0x5bd51c7, "lea rsi, [r14 + 0x18]"),
    (0x5bd5239, "je 0x5bd537c"),
    (0x5bd5260, "cmp dword ptr [rcx + rdi + 0x10], 2"),
    (0x5bd5265, "jne 0x5bd5409"),
    (0x5bd526b, "cmp qword ptr [rcx + rdi + 0x18], rsi"),
    (0x5bd5270, "ja 0x5bd5409"),
    (0x5bd5276, "inc r12"), (0x5bd5279, "add rdi, 0x48"),
    (0x5bd5280, "jne 0x5bd5260"),
    (0x5bd52fc, "je 0x5bd52d9"), (0x5bd5363, "je 0x5bd52d9"),
    (0x5bd539d, "cmp r8, 2"), (0x5bd53a1, "jne 0x5bd53a8"),
    (0x5bd53a3, "cmp qword ptr [rcx + rdi + 0x18], rsi"),
    (0x5bd53a8, "ja 0x5bd5409"),
    (0x5bd53aa, "inc r12"), (0x5bd53ad, "add rdi, 0x48"),
    (0x5bd53b4, "jne 0x5bd5390"), (0x5bd53e0, "ja 0x5bd5409"),
    (0x5bd53ee, "mov r12, rax"), (0x5bd555c, "lea rbp, [r12 + r12*8]"),
    (0x5bd5560, "shl rbp, 3"),
]:
    check(code[pc], instruction)

lengths, pointers = rip(code[0x5bd51d5]), rip(code[0x5bd51e0])


def name(key):
    n, = struct.unpack("<Q", read(lengths + key * 8, 8, ".rodata"))
    return read(relative[pointers + key * 8], n, ".rodata").decode("ascii")


def arguments(prefix):
    # Only handle the observed zero-valued stack arguments.
    key = prefix[-1]
    if key.op_str == "esi, esi" and key.mnemonic == "xor":
        k = 0
    else:
        assert key.mnemonic == "mov" and key.op_str.startswith("esi, ")
        k = key.operands[1].imm
    addr = next(i for i in reversed(prefix) if i.op_str.startswith("rdx, "))
    if addr.mnemonic == "lea":
        assert addr.reg_name(addr.operands[1].mem.base) == "rsp"
        offset = addr.disp
    else:
        assert addr.mnemonic == "mov" and addr.op_str == "rdx, rsp"
        offset = 0
    words = {}
    for i in prefix:
        if (i.mnemonic == "mov" and i.operands[0].type == cs.CS_OP_MEM
                and i.reg_name(i.operands[0].mem.base) == "rsp"
                and i.operands[0].size == 8 and i.operands[1].type == cs.CS_OP_IMM):
            words[i.disp - offset] = i.operands[1].imm
    tag = words[0]
    if tag == 0:
        assert words[48] == 0
        assert [(i.mnemonic, i.op_str) for i in prefix[-6:-3]] == [
            ("xorps", "xmm0, xmm0"), ("movups", "xmmword ptr [rsp + 0x10], xmm0"),
            ("movups", "xmmword ptr [rsp + 0x20], xmm0")]
    else:
        assert tag in (2, 4) and words[8] == 0
    return k, tag


def inserts(ins):
    begin = 0
    rows = []
    for j, i in enumerate(ins):
        if i.mnemonic != "call":
            continue
        if i.operands[0].type == cs.CS_OP_IMM and direct(i) == insert:
            k, tag = arguments(ins[begin:j])
            print(f"{i.address:x} call {insert:x} key={k} {name(k)} tag={tag}", flush=True)
            rows.append((k, tag))
        begin = j + 1
    return rows


outer = fde(0x129aa94, 0x4345010, 1123)
sites = {i.address: i for i in outer}
for pc, dest in [(0x4345366, 0x5bcc8d0), (0x43453d0, 0x5bccf90)]:
    assert sites[pc].mnemonic == "call" and relative[rip(sites[pc])] == dest
    print(f"{pc:x} via {rip(sites[pc]):x} -> {dest:x}", flush=True)

builder = {i.address: i for i in fde(0x13c78e0, 0x5bccf90, 2645)}
handoff = builder[0x5bcd167]
assert handoff.mnemonic == "call" and relative[rip(handoff)] == 0x5bcd9f0
print(f"{handoff.address:x} via {rip(handoff):x} -> 5bcd9f0", flush=True)
header = {i.address: i for i in fde(0x13c7938, 0x5bcd9f0, 2769)}
for pc, instruction in [
    (0x5bcdc4b, "cmp rax, 6"), (0x5bcdc4f, "jne 0x5bcdcbb"),
    (0x5bcdcbe, "cmp rax, 4"), (0x5bcdcc2, "sete al"),
    (0x5bcdcca, "cmp qword ptr [rdx + 0x310], rcx"),
    (0x5bcdcd1, "setae cl"), (0x5bcdcd4, "and cl, al"),
]:
    check(header[pc], instruction)

rows = []
previous = None
for record, start, size in [
    (0x13c7688, 0x5bcc6c0, 240), (0x13c7894, 0x5bcce70, 274),
    (0x13c7764, 0x5bcc9f0, 274), (0x13c77b0, 0x5bccb10, 274),
    (0x13c7848, 0x5bccd50, 274), (0x13c76cc, 0x5bcc7b0, 274),
    (0x13c77fc, 0x5bccc30, 274), (0x13c7718, 0x5bcc8d0, 287),
]:
    pair = fde(record, start, size)
    if previous:
        edge = next(i for i in pair if i.address == start + 71)
        assert edge.mnemonic == "call" and relative[rip(edge)] == previous
        print(f"{edge.address:x} via {rip(edge):x} -> {previous:x}", flush=True)
    previous = start
    calls = inserts(pair)
    assert len(calls) == 2
    rows.extend(calls)
rows += inserts([i for i in outer if 0x4345366 <= i.address <= 0x43453a2])
assert [t for k, t in rows] == [2] * 14 + [0, 4, 4]
assert sorted(k for k, t in rows) == list(range(17))

# Each actual condition is >= the preceding one, so the checked strict
# exits never fire. No duplicate key occurs in the captured call sites.
expected = [name(k) for k, t in rows]
print("expected", *expected, flush=True)


def run(*args):
    return subprocess.check_output(args).decode().strip()


def build(directory, variant):
    root = directory / variant
    root.mkdir()
    for path in ("lib.rs", "hardforks/mod.rs"):
        src = Path("src/reth-ethereum-forks/src") / path
        data = run("git", "show", f"{base}:{src}") if variant == "before" else src.read_text()
        if variant == "mutant" and path != "lib.rs":
            assert data.count("*existing > condition") == 1
            data = data.replace("*existing > condition", "*existing >= condition")
        (root / path).parent.mkdir(exist_ok=True)
        (root / path).write_text(data)
    rust = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3",
            "-Coverflow-checks=yes", "-L", f"dependency={root}"]
    forks = root / "libreth_ethereum_forks.rlib"
    chain = root / "libreth_chainspec.rlib"
    run(*rust, "--crate-type=rlib", "--crate-name=reth_ethereum_forks",
        root / "lib.rs", "-o", forks)
    run(*rust, "--crate-type=rlib", "--crate-name=reth_chainspec",
        "--extern", f"reth_ethereum_forks={forks}", "src/reth-chainspec/src/lib.rs", "-o", chain)
    exe = root / "schedule"
    run(*rust, "--extern", f"reth_chainspec={chain}", packet / "schedule.rs", "-o", exe)
    return exe


def compare(exe, inputs, wanted):
    actual = run(exe, *(f"{k}/{t}" for k, t in inputs)).split()
    assert len(actual) == len(wanted)
    errors = sum(a != b for a, b in zip(actual, wanted))
    print(exe.parent.name, "mismatches", errors, *actual, flush=True)
    return errors


print(run("rustc", "+1.95.0", "--version"), flush=True)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    directory = Path(tmp)
    assert compare(build(directory, "before"), rows, expected) == 15
    current = build(directory, "current")
    assert compare(current, rows, expected) == 0
    assert compare(build(directory, "mutant"), rows, expected) == 16
    # Corrupt the last decoded block key to repeat Frontier instead of
    # GrayGlacier. Retain removes the old Frontier before reinsertion.
    damaged = rows.copy()
    damaged[13] = rows[0]
    assert compare(current, damaged, expected[1:13] + expected[:1] + expected[14:]) == 0
    print("duplicate-key control: 16 rows, Frontier moved to end of block group", flush=True)
