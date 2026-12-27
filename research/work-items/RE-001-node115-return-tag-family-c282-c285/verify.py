#!/usr/bin/env python3
import hashlib, json
from pathlib import Path

EXPECTED_EXCERPTS_OBJDUMP_TXT_EXACT = ['4d4ac7f: e8 0c 76 b4 ff    call 4892290', '4d4ac84: 48 c7 03 02 00 00 00 movq $2,(%rbx)', '4d4ac93: c3                 ret', '4d4acfb: e8 90 75 b4 ff    call 4892290', '4d4ad00: 48 89 d8           mov %rbx,%rax', '4d4ad08: c3                 ret', '4d4ad6b: e8 20 75 b4 ff    call 4892290', '4d4ad70: 48 89 d8           mov %rbx,%rax', '4d4ad78: c3                 ret', '4d4addb: e8 b0 74 b4 ff    call 4892290', '4d4ade0: 48 89 d8           mov %rbx,%rax', '4d4ade8: c3                 ret']

def excerpts_objdump_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_EXCERPTS_OBJDUMP_TXT_EXACT else 'excerpts.objdump.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if excerpts_objdump_txt_exact_mismatch(open(_exact_dir / 'excerpts.objdump.txt').read().splitlines()):
    raise AssertionError('excerpts.objdump.txt exact mismatch')


ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DATA = json.loads((Path(__file__).parent / "records.json").read_text())

def read(va, n):
    # This artifact maps virtual address 0x1000 above the file offset.
    raw = TARGET.read_bytes()
    off = int(va, 16) - 0x1000
    return raw[off:off+n].hex()

actual = hashlib.sha256(TARGET.read_bytes()).hexdigest()
assert actual == SHA, (actual, SHA)
assert DATA["sha256"] == SHA and len(DATA["families"]) == 4
for f in DATA["families"]:
    assert int(f["start"], 16) < int(f["end"], 16)
    assert read(f["call"], len(f["call_bytes"]) // 2) == f["call_bytes"]
    assert read(f["terminal"], len(f["terminal_bytes"]) // 2) == f["terminal_bytes"]
    assert read(f["ret"], len(f["ret_bytes"]) // 2) == f["ret_bytes"]
print(json.dumps({"target_sha256": actual, "families_verified": 4, "captured_code_executed_or_emulated": False}, sort_keys=True))
