#!/usr/bin/env python3
"""Check this packet's exact file whitelist and SHA-256 manifest."""
import hashlib
from pathlib import Path

import json

EXPECTED_RECORDS_EXACT = {'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'coordinate_system': 'ELF virtual address, half-open ranges', 'function': {'start': 44025984, 'end': 44026033, 'size': 49, 'file_offset': 44021888, 'sha256': '9b53b28d56b050e0fb3b421ec6eadfe83deb4d37b53dad0b4c3b0328190dcce4', 'fde': {'fde': 14123856, 'cie': 13266648, 'start': 44025984, 'end': 44026033, 'lsda': None}, 'fde_raw': '100000007c140d002845c8013100000000000000', 'cie_raw': '1400000000000000017a5200017810011b0c070890010000', 'padding_start': 44026033, 'padding_bytes': 'cccccccccccccccccccccccccccccc', 'instructions': [{'va': 44025984, 'bytes': '488b02', 'effect': 'load rax from [rdx+0]'}, {'va': 44025987, 'bytes': '480106', 'effect': 'add rax to [rsi+0], set carry'}, {'va': 44025990, 'bytes': '488b4208', 'effect': 'load rax from [rdx+8]'}, {'va': 44025994, 'bytes': '48114608', 'effect': 'add rax and carry to [rsi+8], set carry'}, {'va': 44025998, 'bytes': '488b4210', 'effect': 'load rax from [rdx+16]'}, {'va': 44026002, 'bytes': '48114610', 'effect': 'add rax and carry to [rsi+16], set carry'}, {'va': 44026006, 'bytes': '488b4218', 'effect': 'load rax from [rdx+24]'}, {'va': 44026010, 'bytes': '48114618', 'effect': 'add rax and carry to [rsi+24], set carry'}, {'va': 44026014, 'bytes': '0f1006', 'effect': 'load 16 bytes from [rsi+0] into xmm0'}, {'va': 44026017, 'bytes': '0f1107', 'effect': 'store xmm0 to [rdi+0]'}, {'va': 44026020, 'bytes': '0f104610', 'effect': 'load 16 bytes from [rsi+16] into xmm0'}, {'va': 44026024, 'bytes': '0f114710', 'effect': 'store xmm0 to [rdi+16]'}, {'va': 44026028, 'bytes': '0f924720', 'effect': 'store carry as byte at [rdi+32]'}, {'va': 44026032, 'bytes': 'c3', 'effect': 'return'}], 'callee_count': 0}, 'caller_census': {'method': 'all byte offsets in .text, e8/e9 rel32', 'candidates': [{'va': 44165047, 'opcode': 'e8', 'bytes': 'e8c4e0fdff'}], 'candidate_count': 1, 'confirmed_direct_calls': 1, 'caller_fde': {'fde': 18265476, 'cie': 17028612, 'start': 44162384, 'end': 44166001, 'lsda': 2426384}, 'caller_context_start': 44165031, 'caller_context_hex': '488dbc24b0000000488db42430010000e8c4e0fdff80bc24d000000000'}}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

root = Path(__file__).resolve().parent
if records_exact_mismatch(json.loads((root / 'records.json').read_text())):
    raise SystemExit('records.json exact mismatch')
names = {'README.md', 'records.json', 'verify.py'}
if {p.name for p in root.iterdir()} != names | {'MANIFEST.sha256'}:
    raise SystemExit('unexpected packet contents')
lines = (root / 'MANIFEST.sha256').read_text().splitlines()
expected = [f'{hashlib.sha256((root / n).read_bytes()).hexdigest()}  {n}' for n in sorted(names)]
if lines != expected:
    raise SystemExit('packet manifest mismatch')
print('Packet whitelist and SHA-256 manifest verified')
