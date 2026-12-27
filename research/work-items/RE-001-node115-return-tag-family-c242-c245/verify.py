#!/usr/bin/env python3
import hashlib, json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / "artifacts/node/115/hl-node"
PACKET = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

def die(msg): raise SystemExit(msg)
def read(va, n):
    # Node #115's executable .text mapping is VA 0x1000 above file offsets.
    b = TARGET.read_bytes()[va - 0x1000:va - 0x1000 + n]
    if len(b) != n: die("short ELF read")
    return b

EXPECTED_EXCERPTS_OBJDUMP_TXT_EXACT = ['4d498bf: e8 cc 89 b4 ff    call 4892290', '4d498ce: 48 89 03           mov %rax,(%rbx)', '4d498d9: c3                 ret', '4d4993f: e8 4c 89 b4 ff    call 4892290', '4d4994e: 48 89 03           mov %rax,(%rbx)', '4d49959: c3                 ret', '4d499bb: e8 d0 88 b4 ff    call 4892290', '4d499c0: 48 89 d8           mov %rbx,%rax', '4d499c8: c3                 ret', '4d49a2b: e8 60 88 b4 ff    call 4892290', '4d49a30: 48 89 d8           mov %rbx,%rax', '4d49a38: c3                 ret']

def excerpts_objdump_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_EXCERPTS_OBJDUMP_TXT_EXACT else 'excerpts.objdump.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if excerpts_objdump_txt_exact_mismatch(open(_exact_dir / 'excerpts.objdump.txt').read().splitlines()):
        raise AssertionError('excerpts.objdump.txt exact mismatch')
    if hashlib.sha256(TARGET.read_bytes()).hexdigest() != SHA: die("target digest mismatch")
    rec = json.loads((PACKET/"records.json").read_text())
    if rec["sha256"] != SHA or len(rec["families"]) != 4: die("record mismatch")
    for f in rec["families"]:
        start, end = int(f["start"],16), int(f["end"],16)
        call, ret = int(f["call"],16), int(f["ret"],16)
        if end <= start or not (start <= call < end and start <= ret < end): die("boundary mismatch")
        if read(call, len(bytes.fromhex(f["call_bytes"]))).hex() != f["call_bytes"]: die(f["id"]+" call mismatch")
        if read(int(f["terminal"],16), len(bytes.fromhex(f["terminal_bytes"]))).hex() != f["terminal_bytes"]: die(f["id"]+" terminal mismatch")
        if read(ret, len(bytes.fromhex(f["ret_bytes"]))).hex() != f["ret_bytes"]: die(f["id"]+" ret mismatch")
    for f in rec["families"][:2]:
        if read(int(f["constant_load"],16), len(bytes.fromhex(f["constant_load_bytes"]))).hex() != f["constant_load_bytes"]: die(f["id"]+" constant mismatch")
        if read(int(f["terminal"],16), 3).hex() != "488903": die(f["id"]+" store mismatch")
    print(json.dumps({"target_sha256":SHA,"families_verified":4,"captured_code_executed_or_emulated":False}, indent=2))
if __name__ == "__main__": main()
