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

EXPECTED_RECORDS_EXACT = {'target': 'node115', 'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'families': [{'id': 'c286', 'fde': '0xf19c20', 'start': '0x4d4adf0', 'end': '0x4d4ae64', 'call': '0x4d4ae4f', 'call_bytes': 'e83c74b4ff', 'terminal': '0x4d4ae54', 'terminal_bytes': '48c70301000000', 'ret': '0x4d4ae63', 'ret_bytes': 'c3', 'store': '0x1'}, {'id': 'c287', 'fde': '0xf19c40', 'start': '0x4d4ae70', 'end': '0x4d4aed9', 'call': '0x4d4aecb', 'call_bytes': 'e8c073b4ff', 'terminal': '0x4d4aed0', 'terminal_bytes': '4889d8', 'ret': '0x4d4aed8', 'ret_bytes': 'c3'}, {'id': 'c288', 'fde': '0xf19c60', 'start': '0x4d4aee0', 'end': '0x4d4af54', 'call': '0x4d4af3f', 'call_bytes': 'e84c73b4ff', 'terminal': '0x4d4af44', 'terminal_bytes': '48c70302000000', 'ret': '0x4d4af53', 'ret_bytes': 'c3', 'store': '0x2'}, {'id': 'c289', 'fde': '0xf19c80', 'start': '0x4d4af60', 'end': '0x4d4afc9', 'call': '0x4d4afbb', 'call_bytes': 'e8d072b4ff', 'terminal': '0x4d4afc0', 'terminal_bytes': '4889d8', 'ret': '0x4d4afc8', 'ret_bytes': 'c3'}], 'limits': 'Static ELF observation only; no captured code execution or runtime reachability claim.'}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_EXCERPTS_OBJDUMP_EXACT = ['4d4ae4f: e8 3c 74 b4 ff    call 4892290', '4d4ae54: 48 c7 03 01 00 00 00 movq $1,(%rbx)', '4d4ae63: c3                 ret', '4d4aecb: e8 c0 73 b4 ff    call 4892290', '4d4aed0: 48 89 d8           mov %rbx,%rax', '4d4aed8: c3                 ret', '4d4af3f: e8 4c 73 b4 ff    call 4892290', '4d4af44: 48 c7 03 02 00 00 00 movq $2,(%rbx)', '4d4af53: c3                 ret', '4d4afbb: e8 d0 72 b4 ff    call 4892290', '4d4afc0: 48 89 d8           mov %rbx,%rax', '4d4afc8: c3                 ret']

def excerpts_objdump_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_EXCERPTS_OBJDUMP_EXACT else 'excerpts.objdump.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if records_exact_mismatch(__import__('json').loads((_packet / 'records.json').read_text())):
        raise SystemExit('records.json exact mismatch')
    if excerpts_objdump_exact_mismatch((_packet / 'excerpts.objdump.txt').read_text().splitlines()):
        raise SystemExit('excerpts.objdump.txt exact mismatch')

_exact_packet_check()
