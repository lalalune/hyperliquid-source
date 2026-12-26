#!/usr/bin/env python3
"""Verify this packet's exact file whitelist and SHA-256 manifest."""
import hashlib
from pathlib import Path

import json

EXPECTED_RECORDS_EXACT = {'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'window': {'start_va': '0x2995ab0', 'end_va': '0x2995aea', 'file_offset': '0x2994ab0', 'size': 58, 'body_sha256': 'b4397d5b09239add74b760338497bd4a84d0703975daf03592d823afd15271f4', 'padding_hex': 'cccccccccccc'}, 'unwind': {'fde_file_offset': '0xd73a50', 'fde_section_offset': '0xccb78', 'cie_file_offset': '0xca6ed8', 'cie_section_offset': '0x0', 'fde_bytes': '100000007ccb0c005820c2013a00000000000000', 'cie_bytes': '1400000000000000017a5200017810011b0c070890010000', 'lsda': None}, 'instructions': [{'va': '0x2995ab0', 'bytes': '488b4730', 'instruction': 'mov rax, [rdi+0x30]'}, {'va': '0x2995ab4', 'bytes': '488d48fe', 'instruction': 'lea rcx, [rax-2]'}, {'va': '0x2995ab8', 'bytes': '4881f9fd030000', 'instruction': 'cmp rcx, 0x3fd'}, {'va': '0x2995abf', 'bytes': '7726', 'instruction': 'ja 0x2995ae7'}, {'va': '0x2995ac1', 'bytes': '488d4801', 'instruction': 'lea rcx, [rax+1]'}, {'va': '0x2995ac5', 'bytes': '488b5728', 'instruction': 'mov rdx, [rdi+0x28]'}, {'va': '0x2995ac9', 'bytes': '48c1e005', 'instruction': 'shl rax, 5'}, {'va': '0x2995acd', 'bytes': '0f104402c0', 'instruction': 'movups xmm0, [rdx+rax-0x40]'}, {'va': '0x2995ad2', 'bytes': '0f104c02d0', 'instruction': 'movups xmm1, [rdx+rax-0x30]'}, {'va': '0x2995ad7', 'bytes': '0f114c0210', 'instruction': 'movups [rdx+rax+0x10], xmm1'}, {'va': '0x2995adc', 'bytes': '0f110402', 'instruction': 'movups [rdx+rax], xmm0'}, {'va': '0x2995ae0', 'bytes': '48894f30', 'instruction': 'mov [rdi+0x30], rcx'}, {'va': '0x2995ae4', 'bytes': '31c0', 'instruction': 'xor eax, eax'}, {'va': '0x2995ae6', 'bytes': 'c3', 'instruction': 'ret'}, {'va': '0x2995ae7', 'bytes': 'b02d', 'instruction': 'mov al, 0x2d'}, {'va': '0x2995ae9', 'bytes': 'c3', 'instruction': 'ret'}], 'callees': [], 'direct_rel32_transfers': [], 'relative_relocations': [{'record_file_offset': '0x61c68', 'slot_va': '0x6441618', 'type': 'R_X86_64_RELATIVE', 'addend': '0x2995ab0'}, {'record_file_offset': '0x639f0', 'slot_va': '0x6442308', 'type': 'R_X86_64_RELATIVE', 'addend': '0x2995ab0'}], 'counts': {'instructions': 16, 'callees': 0, 'direct_rel32_transfers': 0, 'relative_relocations': 2}}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

root = Path(__file__).resolve().parent
if records_exact_mismatch(json.loads((root / 'records.json').read_text())):
    raise SystemExit('records.json exact mismatch')
names = ('README.md', 'records.json', 'verify.py')
expected = set(names) | {'MANIFEST.sha256'}
if {p.name for p in root.iterdir()} != expected:
    raise SystemExit('unexpected or missing packet files')
manifest = ''.join(hashlib.sha256((root / name).read_bytes()).hexdigest() + '  ' + name + '\n' for name in names)
if (root / 'MANIFEST.sha256').read_text(encoding='ascii') != manifest:
    raise SystemExit('manifest mismatch')
print('Packet whitelist and SHA-256 manifest verified')
