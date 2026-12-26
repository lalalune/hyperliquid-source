"""Run from repository root. Only the independently built Rust probe executes."""
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import unpack_from
from subprocess import run
from tempfile import TemporaryDirectory

import capstone as cs
from elftools.elf.elffile import ELFFile

EXPECTED_TESTS_EXACT = ['Linux x86_64', 'rustc 1.95.0 (59807616e 2026-04-14)', 'Python 3.12.3', '   Compiling node115-rng-refill v0.1.0 (/var/tmp/hl115/part-foundation-44/tree/src/node115-rng-refill)', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.17s', '     Running unittests src/lib.rs (src/node115-rng-refill/target/debug/deps/node115_rng_refill-25bfd9cc91dd89f5)', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/dispatch.rs (src/node115-rng-refill/target/debug/deps/dispatch-c8abedd8a948ca77)', '', 'running 2 tests', 'test high_word_suppresses_detection_without_selecting_an_arm ... ok', 'test detector_return_and_published_word_have_distinct_roles ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', '', '     Running tests/refill.rs (src/node115-rng-refill/target/debug/deps/refill-3172acbf00be8b00)', '', 'running 3 tests', 'test consecutive_refills_equal_corresponding_block_positions ... ok', 'test counter_wrap_preserves_key_and_other_tail_words ... ok', 'test zero_input_first_block_matches_independent_reference ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/target_emulation.rs (src/node115-rng-refill/target/debug/deps/target_emulation-415a8ebc2d5fd3fa)', '', 'running 2 tests', 'test corrupted_target_rows_are_rejected ... ok', 'test refill_matches_every_emulated_node115_row ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Doc-tests node115_rng_refill', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Compiling node115-rng-refill v0.1.0 (/var/tmp/hl115/part-foundation-44/tree/src/node115-rng-refill)', '    Finished `release` profile [optimized] target(s) in 0.86s', '     Running unittests src/lib.rs (src/node115-rng-refill/target/release/deps/node115_rng_refill-d94aa2e1834b5e36)', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/dispatch.rs (src/node115-rng-refill/target/release/deps/dispatch-60e3a972c1a3ff9c)', '', 'running 2 tests', 'test detector_return_and_published_word_have_distinct_roles ... ok', 'test high_word_suppresses_detection_without_selecting_an_arm ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/refill.rs (src/node115-rng-refill/target/release/deps/refill-e5fe5138aec2175a)', '', 'running 3 tests', 'test consecutive_refills_equal_corresponding_block_positions ... ok', 'test counter_wrap_preserves_key_and_other_tail_words ... ok', 'test zero_input_first_block_matches_independent_reference ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/target_emulation.rs (src/node115-rng-refill/target/release/deps/target_emulation-2169eaf2e099779f)', '', 'running 2 tests', 'test refill_matches_every_emulated_node115_row ... ok', 'test corrupted_target_rows_are_rejected ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Doc-tests node115_rng_refill', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '    Checking node115-rng-refill v0.1.0 (/var/tmp/hl115/part-foundation-44/tree/src/node115-rng-refill)', '    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.37s']

def tests_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_TESTS_EXACT else 'tests.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if tests_exact_mismatch(open(_exact_dir / 'tests.log').read().splitlines()):
    raise AssertionError('tests.log exact mismatch')


if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
source = Path("src/node115-rng-refill/src/dispatch.rs")
target = Path("artifacts/node/115/hl-node")
raw = target.read_bytes()
digest = sha256(raw).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "dispatch.rs", sha256(source.read_bytes()).hexdigest())
entry, fallback = 0x5bba800, 0x5bba86e
arms = {0x5bb9a60, 0x5bba120, 0x5bbb030, 0x5bbb630}
with target.open("rb") as stream:
    elf = ELFFile(stream)
    text = elf.get_section_by_name(".text")
    frame = elf.get_section_by_name(".eh_frame")
    offsets = {s.name: s["sh_offset"] - s["sh_addr"] for s in (text, frame)}
    slots = {0x64dfa60, 0x64dfa68, 0x64e0980}
    rel = {r["r_offset"]: r["r_addend"] for r in
           elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_offset"] in slots and r["r_info_type"] == 8}
assert rel == {0x64dfa60: 0x6500098, 0x64dfa68: 0x5cadd50, 0x64e0980: entry}
for slot in sorted(rel):
    print(f"RELATIVE {slot:x} -> {rel[slot]:x}")

# Common zR CIE, DW_EH_PE_pcrel | DW_EH_PE_sdata4.
cie = 0xca6ed8
off = cie + offsets[".eh_frame"]
assert raw[off+4:off+17] == bytes.fromhex("00000000 01 7a5200 01 78 10 01 1b")
ends = {}
for va in (0xfd7a70, 0xfd7a8c, 0xfd7aa8, 0xfd7b30, 0xfd7b4c, 0xfe3804):
    size, back, delta, extent = unpack_from("<IIii", raw, va + offsets[".eh_frame"])
    assert size >= 13 and va + 4 - back == cie and extent > 0
    start = va + 8 + delta
    ends[start] = start + extent
    print(f"FDE {va:x} {start:x}..{ends[start]:x}")
assert set(ends) == arms | {entry, rel[0x64dfa68]} and ends[entry] == 0x5bbb030
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
bias = offsets[".text"]


def slot_of(i):
    op = i.operands[-1]
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + op.mem.disp


caller = next(md.disasm(raw[0x15013e7+bias:0x15013ed+bias], 0x15013e7))
assert caller.mnemonic == "call" and rel[slot_of(caller)] == entry
print(hex(caller.address), caller.mnemonic, caller.op_str)
body = raw[entry+bias:ends[entry]+bias]


def decode(data, report=False):
    cfg = {}
    for i in md.disasm(data, entry):
        if fallback <= i.address < 0x5bbaf66:
            continue
        m, args = i.mnemonic, i.op_str
        value = None
        if m.startswith("j"):
            value = i.operands[0].imm
        elif m == "test":
            op = i.operands[1]
            value = (i.operands[0].size * 8, op.imm if op.type == cs.CS_OP_IMM else -1)
        elif m == "call":
            assert slot_of(i) == 0x64dfa68
        elif m == "mov" and "rip" in args:
            assert slot_of(i) == 0x64dfa60
        elif args == "rax, qword ptr [rbx]":
            m = "load"
        else:
            assert m in ("mov", "push", "pop", "add", "sub")
            assert not args.startswith(("rax,", "eax,"))
        cfg[i.address] = (m, value, i.address + i.size)
        if report and (m in ("test", "load", "call") or m.startswith("j") or "rip" in args):
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {args}")
    assert {v for m, v, _ in cfg.values() if m == "jmp"} == arms
    return cfg


def walk(cfg, words, visited):
    pc, events, loads, calls = entry, "", 0, 0
    for _ in range(100):
        if pc in arms or pc == fallback:
            return f"{pc:x} {events}"
        visited.add(pc)
        m, v, pc = cfg[pc]
        if m == "load":
            rax = words[loads]
            loads += 1
            events += "L"
        elif m == "call":
            rax = words[4 + calls]
            calls += 1
            events += "D"
        elif m == "test":
            width, mask = v
            result = rax & mask & ((1 << width) - 1)
            zero, sign = result == 0, result >> (width - 1)
        elif m.startswith("j"):
            if {"je": zero, "jne": not zero, "js": sign, "jns": not sign, "jmp": True}[m]:
                pc = v
    raise AssertionError("dispatch failed to terminate")


cfg = decode(body, True)
# Exhaust all stable low words, then independently vary cache/detector outcomes.
cases = [(w,)*4 + (0,)*4 for w in range(65536)]
high = 1 << 63
for pairs in product([(high, 0), (65535, 0), (0, 0), (0, 65535)], repeat=4):
    loads = tuple(word for word, _ in pairs)
    replies = tuple(reply for word, reply in pairs if word == 0)
    cases.append(loads + replies + (0,) * (4 - len(replies)))
visited = set()
expected = [walk(cfg, row, visited) for row in cases]
assert visited == cfg.keys()
assert len(set(expected)) == 2 + 4 + 8 + 16 + 16
print("instructions", len(visited), "cases", len(cases), "distinct traces", len(set(expected)))
print("destinations", sorted(Counter(x.split()[0] for x in expected).items()))
with TemporaryDirectory(dir="work") as tmp:
    lib, exe = Path(tmp)/"libdispatch.rlib", Path(tmp)/"probe"
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Dwarnings"]
    run(rust + ["--crate-type=rlib", str(source), "-o", lib], check=True)
    run(rust + [str(packet/"probe.rs"), "--extern", f"dispatch={lib}", "-o", exe], check=True)
    inputs = "".join(" ".join(map(str, row)) + "\n" for row in cases)
    actual = run([exe], text=True, capture_output=True, input=inputs, check=True).stdout.splitlines()
assert len(actual) == len(expected)
for row, got, want in zip(cases, actual, expected):
    assert got == want, (row, got, want)
print("Rust paths and ordered callbacks matched", len(actual))
for addr, old, new in [(0x5bba817, 0x48, 0x40), (0x5bba869, 0x85, 0x84)]:
    corrupt = bytearray(body)
    assert corrupt[addr-entry] == old
    corrupt[addr-entry] = new
    mutant = decode(bytes(corrupt))
    mismatches = Counter()
    for row, got in zip(cases, actual):
        bad = walk(mutant, row, visited)
        if bad != got:
            mismatches["events only" if bad.split()[0] == got.split()[0] else "route"] += 1
    assert mismatches
    print(f"rejected {addr:x} {old:02x}->{new:02x}", dict(mismatches))
