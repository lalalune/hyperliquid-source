
EXPECTED_EXCERPTS_OBJDUMP_EXACT = ['4d4b604: e8 87 6c b4 ff    call 4892290', '4d4b609: 48 89 d8           mov %rbx,%rax', '4d4b611: c3                 ret', '4d4b684: e8 07 6c b4 ff    call 4892290', '4d4b689: 48 89 d8           mov %rbx,%rax', '4d4b691: c3                 ret', '4d4b708: e8 83 6b b4 ff    call 4892290', '4d4b70d: 48 c7 03 01 00 00 00 movq $1,(%rbx)', '4d4b71c: c3                 ret', '4d4b788: e8 03 6b b4 ff    call 4892290', '4d4b78d: 48 c7 03 01 00 00 00 movq $1,(%rbx)', '4d4b79c: c3                 ret']

def excerpts_objdump_exact_mismatch(value):
    return None if list(value) == EXPECTED_EXCERPTS_OBJDUMP_EXACT else 'excerpts.objdump.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if excerpts_objdump_exact_mismatch((_packet / 'excerpts.objdump.txt').read_text().splitlines()):
        raise SystemExit('excerpts.objdump.txt exact mismatch')

_exact_packet_check()
#!/usr/bin/env python3
import hashlib,json
from pathlib import Path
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
