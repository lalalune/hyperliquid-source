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

EXPECTED_EXCERPTS_OBJDUMP_TXT_EXACT = ['4d4a11b: e8 70 81 b4 ff    call 4892290', '4d4a120: 48 89 d8           mov %rbx,%rax', '4d4a128: c3                 ret', '4d4a18b: e8 00 81 b4 ff    call 4892290', '4d4a190: 48 89 d8           mov %rbx,%rax', '4d4a198: c3                 ret', '4d4a1ff: e8 8c 80 b4 ff    call 4892290', '4d4a20e: 48 89 03           mov %rax,(%rbx)', '4d4a219: c3                 ret', '4d4a27b: e8 10 80 b4 ff    call 4892290', '4d4a280: 48 89 d8           mov %rbx,%rax', '4d4a288: c3                 ret']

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
        for key in ("call_bytes", "terminal_bytes", "ret_bytes"):
            va = int(f["call" if key == "call_bytes" else "terminal" if key == "terminal_bytes" else "ret"],16)
            if read(va, len(bytes.fromhex(f[key]))).hex() != f[key]: die(f["id"]+" "+key+" mismatch")
        if "constant_load" in f and read(int(f["constant_load"],16), len(bytes.fromhex(f["constant_load_bytes"]))).hex() != f["constant_load_bytes"]: die(f["id"]+" constant mismatch")
    print(json.dumps({"target_sha256":SHA,"families_verified":4,"captured_code_executed_or_emulated":False}, indent=2))
if __name__ == "__main__": main()
