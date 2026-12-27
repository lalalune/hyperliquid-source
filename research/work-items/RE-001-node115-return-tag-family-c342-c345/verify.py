#!/usr/bin/env python3
import hashlib
import json
from pathlib import Path

EXPECTED_EXCERPTS_OBJDUMP_TXT_EXACT = ['4d4c88b: e8 00 5a b4 ff    call 4892290', '4d4c890: 48 89 d8           mov %rbx,%rax', '4d4c898: c3                 ret', '4d4c8fb: e8 90 59 b4 ff    call 4892290', '4d4c900: 48 89 d8           mov %rbx,%rax', '4d4c908: c3                 ret', '4d4c96b: e8 20 59 b4 ff    call 4892290', '4d4c970: 48 89 d8           mov %rbx,%rax', '4d4c978: c3                 ret', '4d4c9db: e8 b0 58 b4 ff    call 4892290', '4d4c9e0: 48 89 d8           mov %rbx,%rax', '4d4c9e8: c3                 ret']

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
    # Target virtual addresses map 0x1000 above file offsets in this artifact.
    return TARGET.read_bytes()[int(va, 16) - 0x1000 : int(va, 16) - 0x1000 + n].hex()


actual = hashlib.sha256(TARGET.read_bytes()).hexdigest()
assert actual == SHA
assert DATA["sha256"] == SHA and len(DATA["families"]) == 4
for family in DATA["families"]:
    assert int(family["start"], 16) < int(family["end"], 16)
    for key in ("call", "terminal", "ret"):
        assert read(family[key], len(family[key + "_bytes"]) // 2) == family[key + "_bytes"]

print(json.dumps({"target_sha256": actual, "families_verified": 4, "captured_code_executed_or_emulated": False}, sort_keys=True))
