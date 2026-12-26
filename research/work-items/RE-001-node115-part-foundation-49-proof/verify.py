"""Static #115 CID reader comparison. Only the independent Rust probe executes."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone as cs

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va, relative_relocations

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x150D640
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def decode(body, start):
    code = {i.address: i for i in MD.disasm(body, start)}
    require(sum(i.size for i in code.values()) == len(body), "partial decode")
    for i in code.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            require(i.operands[0].imm in code, f"branch outside CFG {i.address:x}")
    return code


def check(code, va, expected):
    ins = code[va]
    require(f"{ins.mnemonic} {ins.op_str}" == expected, f"instruction {va:x}")


def rip(ins):
    mem = ins.operands[-1].mem
    require(mem.base == cs.x86.X86_REG_RIP, "missing RIP operand")
    return ins.address + ins.size + mem.disp


def boundary(code):
    check(code, 0x150D68C, "cmp byte ptr [rdx + rax], 0xbf")
    check(code, 0x150D690, "jle 0x150d846")


def compare(messages):
    # Sweep all 64 continuation values and all interior split offsets.
    short, split, pad = messages
    cases = []
    for prefix in ["", "0x"]:
        cases.extend((prefix + "0" * n, short) for n in range(40))
        cases.append((prefix + "0" * 40, "ok"))
        for value in range(64):
            for scalar in [0x80 + value, 0x800 + value, 0x10000 + value]:
                char = chr(scalar)
                width = len(char.encode())
                for offset in range(1, width):
                    for lead in ["0", "1"]:
                        cases.append((prefix + lead + char + "0" * (40 - width + offset), split))
                cases.append((prefix + char + "0" * 40, pad))
    source = ROOT / "src/node115-base/src/address_text.rs"
    print("address_text.rs", hashlib.sha256(source.read_bytes()).hexdigest())
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        exe = Path(tmp) / "probe"
        probe = """
use std::io::{self, BufRead};
#[path = "src/node115-base/src/address_text.rs"] mod reader;
fn main() {
    for line in io::stdin().lock().lines() {
        println!("{}", reader::parse_address20(&line.unwrap()).err().unwrap_or("ok"));
    }
}
"""
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-O", "-", "-o", exe],
                       cwd=ROOT, input=probe, text=True, check=True)
        result = subprocess.check_output([exe], input="".join(s + "\n" for s, _ in cases),
                                         encoding="utf-8").splitlines()
    for (s, expected), actual in zip(cases, result, strict=True):
        require(actual == expected, f"{s!r} got {actual!r}, expected {expected!r}")
    print("Rust comparisons", len(cases), "mismatches 0")


EXPECTED_TESTS_LOG_EXACT = ['Before (new tests against base)', 'test cid_row_retains_the_boundary_error ... FAILED', 'test address_errors_follow_byte_width_then_boundary_then_padding ... FAILED', 'test row_failure_preserves_the_existing_key_order ... ok', '', 'failures:', '', '---- cid_row_retains_the_boundary_error stdout ----', '', "thread 'cid_row_retains_the_boundary_error' (58697) panicked at tests/cid_address.rs:80:5:", 'assertion `left == right` failed', '  left: (0, "nonzero address padding")', ' right: (0, "invalid Address")', '', '---- address_errors_follow_byte_width_then_boundary_then_padding stdout ----', '', "thread 'address_errors_follow_byte_width_then_boundary_then_padding' (58696) panicked at tests/cid_address.rs:52:13:", 'assertion `left == right` failed', '  left: Err("address too short")', ' right: Err("string too short to be Address")', 'note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace', '', '', 'failures:', '    address_errors_follow_byte_width_then_boundary_then_padding', '    cid_row_retains_the_boundary_error', '', 'test result: FAILED. 2 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'error: test failed, to rerun pass `--test cid_address`', 'After', '', 'running 4 tests', 'test address_body_length_prefix_and_hex_pairs ... ok', 'test address_errors_follow_byte_width_then_boundary_then_padding ... ok', 'test row_failure_preserves_the_existing_key_order ... ok', 'test cid_row_retains_the_boundary_error ... ok', '', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def tests_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_TESTS_LOG_EXACT else 'tests.log'


def main():
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if tests_log_exact_mismatch(open(_exact_dir / 'tests.log').read().splitlines()):
        raise AssertionError('tests.log exact mismatch')
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(image).hexdigest() == DIGEST, "digest")
    print("RE-001 #115", DIGEST, "capstone", cs.__version__)
    sections, index = unwind_index(image)
    _, frames = eh_frame_records(image, sections)
    links = relative_relocations(image)
    code = {}
    for start, end in [(START, 0x150D941), (0x155CD10, 0x155CEC7)]:
        entry, = (r for r in index if r["start"] == start)
        frame, = (r for r in frames if r["fde"] == entry["fde"])
        require((frame["start"], frame["end"]) == (start, end), "FDE")
        raw = read_va(image, start, end - start)
        print(f"FDE {frame['fde']:#x} [{start:#x},{end:#x})", hashlib.sha256(raw).hexdigest())
        code.update(decode(raw, start))
    boundary(code)
    for va, expected in {
        0x150D658: "jb 0x150d85c", 0x150D667: "cmp edi, 0x7830",
        0x150D675: "cmp rax, 0x28", 0x150D679: "jb 0x150d85c",
        0x150D686: "add rax, -0x28", 0x150D68A: "je 0x150d696",
        0x150D6A3: "cmp esi, 0x30", 0x150D6A6: "jne 0x150d895",
        0x150D72C: "cmp byte ptr [rcx], 0xc0", 0x150D72F: "jl 0x150d846",
        0x150D852: "call 0x14cbe40", 0x150D857: "jmp 0x150d925",
        0x150D893: "jmp 0x150d8cf", 0x150D8E0: "call 0x14cbdd0",
        0x150D8E5: "jmp 0x150d925", 0x150D929: "mov byte ptr [rbx], 1",
        0x155CDC8: "cmp byte ptr [rsp + 0x28], 1", 0x155CDCD: "je 0x155ce45",
    }.items():
        check(code, va, expected)
    for va, dest in [(0x155CDC2, START), (0x150D8D7, 0x141E3A0)]:
        slot = rip(code[va])
        require(code[va].mnemonic == "call" and links[slot] == dest, "xref")
        print(f"{va:#x} -> {slot:#x} -> {dest:#x}")
    for va in (0x150D87B, 0x150D8B4):
        require(rip(code[va]) == 0x14CE760, "formatter")
    for va in (0x150D887, 0x150D8C0):
        require(read_va(image, rip(code[va]), 2) == b"\xc0\0", "format template")
    messages = []
    for site, length, tagged in [(0x150D85C, 0x150D868, True),
                                 (0x150D846, 0x150D84D, False),
                                 (0x150D895, 0x150D8A1, True)]:
        addr = rip(code[site])
        size = code[length].operands[-1].imm
        if tagged:
            require(size & 1, "literal tag")
            size >>= 1
        messages.append(read_va(image, addr, size).decode("ascii"))
        print(f"{site:#x} -> {addr:#x} len={size}", repr(messages[-1]))
    for va, i in code.items():
        if (0x150D654 <= va <= 0x150D6AF or 0x150D727 <= va <= 0x150D72F
                or 0x150D846 <= va <= 0x150D8E5 or 0x150D925 <= va <= 0x150D929
                or 0x155CDB7 <= va <= 0x155CDCD):
            print(f"{va:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}")
    damaged = bytearray(read_va(image, START, 769))
    damaged[0x150D691 - START] ^= 1  # near JLE -> JG, same target
    mutated = decode(bytes(damaged), START)
    check(mutated, 0x150D690, "jg 0x150d846")
    try:
        boundary(mutated)
    except ValueError as exc:
        print("rejected JLE -> JG:", exc)
    else:
        raise ValueError("mutation escaped")
    compare(messages)


if __name__ == "__main__":
    main()
