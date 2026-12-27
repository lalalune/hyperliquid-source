#!/usr/bin/env python3
import hashlib,json
from pathlib import Path

EXPECTED_EXCERPTS_OBJDUMP_TXT_EXACT = ['4d4b22f: e8 5c 70 b4 ff    call 4892290', '4d4b234: 48 b8 00 00 00 00 00 00 00 80 movabs $0x8000000000000000,%rax', '4d4b249: c3                 ret', '4d4b2ab: e8 e0 6f b4 ff    call 4892290', '4d4b2b0: 48 89 d8           mov %rbx,%rax', '4d4b2b8: c3                 ret', '4d4b31b: e8 70 6f b4 ff    call 4892290', '4d4b320: 48 89 d8           mov %rbx,%rax', '4d4b328: c3                 ret', '4d4b38b: e8 00 6f b4 ff    call 4892290', '4d4b390: 48 89 d8           mov %rbx,%rax', '4d4b398: c3                 ret']

def excerpts_objdump_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_EXCERPTS_OBJDUMP_TXT_EXACT else 'excerpts.objdump.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if excerpts_objdump_txt_exact_mismatch(open(_exact_dir / 'excerpts.objdump.txt').read().splitlines()):
    raise AssertionError('excerpts.objdump.txt exact mismatch')

ROOT=Path(__file__).resolve().parents[3]
TARGET=ROOT/"artifacts/node/115/hl-node"
SHA="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DATA=json.loads((Path(__file__).parent/"records.json").read_text())
def read(va,n):
    # Target virtual addresses map 0x1000 above file offsets in this artifact.
    return TARGET.read_bytes()[int(va,16)-0x1000:int(va,16)-0x1000+n].hex()
actual=hashlib.sha256(TARGET.read_bytes()).hexdigest()
assert actual==SHA
assert DATA["sha256"]==SHA and len(DATA["families"])==4
for f in DATA["families"]:
    assert int(f["start"],16)<int(f["end"],16)
    for k in ("call","terminal","ret"):
        assert read(f[k],len(f[k+"_bytes"])//2)==f[k+"_bytes"]
print(json.dumps({"target_sha256":actual,"families_verified":4,"captured_code_executed_or_emulated":False},sort_keys=True))
