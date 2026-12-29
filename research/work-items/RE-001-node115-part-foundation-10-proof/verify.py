"""RE-001 #3906 static node #115 checks and offline Rust differential."""
import csv
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from collections import Counter

import capstone as cs
from capstone.x86 import X86_OP_IMM

P = Path(__file__).resolve().parent
R = P.parents[2]
sys.path.insert(0, str(R / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'FDE 0x5c8e790..0x5c8e8b3 bytes=291 instructions=82', '5c8e794 807e3802 cmp byte ptr [rsi + 0x38], 2', '5c8e798 7331 jae 0x5c8e7cb', '5c8e7d2 31c0 xor eax, eax', 'FDE 0x5c8e8c0..0x5c8eb16 bytes=598 instructions=156', '5c8e8f1 0fb645d8 movzx eax, byte ptr [rbp - 0x28]', '5c8e8f5 3c02 cmp al, 2', '5c8e8f7 757a jne 0x5c8e973', '5c8e920 803c312f cmp byte ptr [rcx + rsi], 0x2f', '5c8e940 bf01000000 mov edi, 1', '5c8e94a 4883fe01 cmp rsi, 1', '5c8e950 80392e cmp byte ptr [rcx], 0x2e', '5c8e955 4801f7 add rdi, rsi', '5c8e961 4801f9 add rcx, rdi', '5c8e964 4829fa sub rdx, rdi', '5c8e967 75a7 jne 0x5c8e910', '5c8e973 807dd902 cmp byte ptr [rbp - 0x27], 2', '5c8e97f 7762 ja 0x5c8e9e3', '5c8e9a6 e8e5fdffff call 0x5c8e790', '5c8ea06 e885fdffff call 0x5c8e790', '5c8ea0b 80bd68ffffff0a cmp byte ptr [rbp - 0x98], 0xa', '5c8ea1b 482b9560ffffff sub rdx, qword ptr [rbp - 0xa0]', '5c8ea2f 75cf jne 0x5c8ea00', '5c8eaab e8e0fcffff call 0x5c8e790', '5c8eadd 488b45a0 mov rax, qword ptr [rbp - 0x60]', 'rejected cmp al,1 at 5c8e8f5: front gate', 'FDE 0x5cab560..0x5cab971 bytes=1041 instructions=275', '5cab5ab 0f8789000000 ja 0x5cab63a', '5cab5f4 e89731feff call 0x5c8e790', '5cab640 0f8475010000 je 0x5cab7bb', '5cab671 e81a31feff call 0x5c8e790', '5cab69b 4c2b7d98 sub r15, qword ptr [rbp - 0x68]', '5cab6a5 4d897e08 mov qword ptr [r14 + 8], r15', '5cab6a9 803b0a cmp byte ptr [rbx], 0xa', '5cab6c5 e8c630feff call 0x5c8e790', '5cab769 e82230feff call 0x5c8e790', '5cab7e6 e8a52ffeff call 0x5c8e790', '5cab81a 4d896608 mov qword ptr [r14 + 8], r12', '5cab81e 803b0a cmp byte ptr [rbx], 0xa', '5cab836 e8552ffeff call 0x5c8e790', '5cab87b 41c6463901 mov byte ptr [r14 + 0x39], 1', 'rustc 1.95.0 (59807616e 2026-04-14)', 'Reverse first mismatch 4070 2f7374617465626373746174657374617465 consumed=18 off=1 len=17 vs consumed=17 off=1 len=17', "Reverse rows {'parse_back': 180, 'as_path': 210, 'next_back': 212, 'next_back_drain': 831} mismatches {'parse_back': 15, 'as_path': 63, 'next_back': 33, 'next_back_drain': 356}", "Body rows {'parse_back': 180, 'as_path': 210, 'next_back': 212, 'next_back_drain': 831} mismatches {}"]

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FRAMES = {
    0x5c8e790: (0x5c8e8b3, "2a5400f50de5217ef3b52a8cfc7195ee82d9cba89b9621139d573f55322c97cd"),
    0x5c8e8c0: (0x5c8eb16, "441bd53c8ad5de0307927554fd59bafa96cc2bd411b308ca88ee9bad4a43619c"),
    0x5cab560: (0x5cab971, "969e7b89df3bbcae23c4cba1f0876a424c4eaa8e76dfdeb78ae87740fe31517a"),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def front_gate(body):
    # jne bypasses the leading scan unless the cloned front byte is 2.
    check(body[0x35:0x39] == bytes.fromhex("3c02757a"), "front gate")


def inspect_target():
    data = (R / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == TARGET, "capture digest")
    print("RE-001 #3906 node #115", TARGET, "capstone", cs.__version__)
    table = sections(data)
    _, frames = eh_frame_records(data, table)
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    sites = set()
    for start, (end, digest) in FRAMES.items():
        overlaps = [(f["start"], f["end"]) for f in frames
                    if f["start"] < end and start < f["end"]]
        check(overlaps == [(start, end)], "FDE extent")
        sec, = [s for s in table if s["type"] != 8 and s["address"] <= start
                and end <= s["address"] + s["size"]]
        off = sec["offset"] + start - sec["address"]
        body = data[off:off + end - start]
        check(sha(body) == digest, "FDE bytes")
        ins = {i.address: i for i in decoder.disasm(body, start)}
        check(b"".join(i.bytes for i in ins.values()) == body, "partition")
        print(f"FDE {start:#x}..{end:#x} bytes={len(body)} instructions={len(ins)}")
        for a, i in ins.items():
            if i.group(cs.CS_GRP_JUMP):
                check(i.operands[0].type == X86_OP_IMM and i.operands[0].imm in ins,
                      f"branch {a:x}")
            direct = (i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM
                      and i.operands[0].imm == 0x5c8e790)
            if direct:
                sites.add(a)
            if direct or a in {
                0x5c8e794, 0x5c8e798, 0x5c8e7d2, 0x5c8e8f1, 0x5c8e8f5,
                0x5c8e8f7, 0x5c8e920, 0x5c8e940, 0x5c8e94a, 0x5c8e950,
                0x5c8e955, 0x5c8e961, 0x5c8e964, 0x5c8e967, 0x5c8e973,
                0x5c8e97f, 0x5c8ea0b, 0x5c8ea1b, 0x5c8ea2f, 0x5c8eadd,
                0x5cab5ab, 0x5cab640, 0x5cab69b, 0x5cab6a5, 0x5cab6a9,
                0x5cab81a, 0x5cab81e, 0x5cab87b,
            }:
                print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
        if start == 0x5c8e8c0:
            front_gate(body)
            corrupt = bytearray(body)
            corrupt[0x36] = 1
            try:
                front_gate(corrupt)
            except ValueError as exc:
                print("rejected cmp al,1 at 5c8e8f5:", exc)
            else:
                raise ValueError("accepted changed front comparison")
    check({0x5c8ea06, 0x5cab671, 0x5cab6c5, 0x5cab7e6, 0x5cab836} <= sites, "body calls")


def expected(entry, result):
    if entry == "as_path":
        return result
    if entry == "parse_back":
        return re.sub(r" kind=0x[89a]", "", result)
    steps = []
    for step in result.split("|"):
        tag, length, state, *span = step.split()
        check(state in ("state=22", "state=21"), step)
        if tag == "Normal":
            tag += "@" + span[0].removeprefix("piece=")
        steps.append(f"{tag} {length}")
    return "|".join(steps)


def compare():
    cases = P.parent / "RE-016-path-components-115/cases.tsv"
    check(sha(cases.read_bytes()) == "28883d54e9e80d24f26215a60593492ad08decbefb530c08b2052996950c3b05",
          "static trace digest")
    with cases.open() as f:
        rows = [r for r in csv.DictReader(f, delimiter="\t") if r["front"] == r["back"] == "2"]
    counts = Counter(r["entry"] for r in rows)
    check(counts == dict(as_path=210, next_back=212, next_back_drain=831, parse_back=180), counts)
    inputs = "".join(r["entry"] + "\t" + r["path_hex"].replace("-", "") + "\n" for r in rows)
    units = R / "src/node115-reverse-path-components/src"
    probe = (P / "probe.rs").read_text()
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    with tempfile.TemporaryDirectory(dir=R / "work") as tmp:
        src = Path(tmp) / "comparison.rs"
        exe = src.with_suffix("")
        rlib = Path(tmp) / "libnode115_reverse_path_components.rlib"
        rustc = ["rustc", "+1.95.0", "--edition=2021", "-O"]
        subprocess.run(rustc + ["--crate-type=rlib", "--crate-name=node115_reverse_path_components",
                                units / "lib.rs", "-o", rlib], check=True)
        for constructor, unit in [("Reverse", "lib.rs"), ("Body", "body.rs")]:
            src.write_text((units / unit).read_text() + "\n" + probe.replace("Body::new", constructor + "::new"))
            subprocess.run(rustc + [src, "--extern", f"node115_reverse_path_components={rlib}",
                                    "-o", exe], check=True)
            out = subprocess.check_output([exe], input=inputs, text=True).splitlines()
            check(len(out) == len(rows), "missing output")
            errors = Counter()
            for r, got in zip(rows, out):
                check(r["match"] == "yes", r["case"])
                want = expected(r["entry"], r["result"])
                if got != want:
                    if not errors:
                        print(constructor, "first mismatch", r["case"], r["path_hex"], want, "vs", got)
                    errors[r["entry"]] += 1
            print(constructor, "rows", dict(counts), "mismatches", dict(errors))
            check(bool(errors) == (constructor == "Reverse"), "constructor differential")


if __name__ == "__main__":
    inspect_target()
    compare()
