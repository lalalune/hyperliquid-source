#!/usr/bin/env python3
"""Verify only the expected packet files against the manifest."""
import hashlib
from pathlib import Path

p = Path(__file__).resolve().parent
names = {"README.md", "records.json", "verify.py"}
lines = (p / "MANIFEST.sha256").read_text().splitlines()
seen = set()
for line in lines:
    h, sep, name = line.partition("  ")
    if sep != "  " or name not in names or name in seen or len(h) != 64:
        raise SystemExit("invalid manifest whitelist")
    if hashlib.sha256((p / name).read_bytes()).hexdigest() != h:
        raise SystemExit("packet hash mismatch: " + name)
    seen.add(name)
if seen != names or {x.name for x in p.iterdir()} != names | {"MANIFEST.sha256"}:
    raise SystemExit("packet file set changed")
print("Packet manifest and whitelist OK")

EXPECTED_RECORDS_EXACT = {'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'coordinate_system': 'ELF virtual address', 'window': {'start': 72684752, 'end_exclusive': 72684835, 'size': 83, 'file_offset': 72680656, 'body_sha256': '00bc78a91f54a791f2a241c7673c49ffbba6874ef36928bb474faa0f94add03b', 'fde': 15530844, 'cie': 13266648, 'lsda': None, 'padding_end_exclusive': 72684848, 'padding_hex': 'cccccccccccccccccccccccccc'}, 'instructions': [{'address': 72684752, 'bytes': '488b4f18', 'instruction': 'mov rcx,[rdi+0x18]'}, {'address': 72684756, 'bytes': '4885c9', 'instruction': 'test rcx,rcx'}, {'address': 72684759, 'bytes': '7429', 'instruction': 'je 0x4551502'}, {'address': 72684761, 'bytes': '488b37', 'instruction': 'mov rsi,[rdi]'}, {'address': 72684764, 'bytes': '488b7f10', 'instruction': 'mov rdi,[rdi+0x10]'}, {'address': 72684768, 'bytes': '31c0', 'instruction': 'xor eax,eax'}, {'address': 72684770, 'bytes': '4839f7', 'instruction': 'cmp rdi,rsi'}, {'address': 72684773, 'bytes': '4889f2', 'instruction': 'mov rdx,rsi'}, {'address': 72684776, 'bytes': '480f42d0', 'instruction': 'cmovb rdx,rax'}, {'address': 72684780, 'bytes': '4829fa', 'instruction': 'sub rdx,rdi'}, {'address': 72684783, 'bytes': '4801f2', 'instruction': 'add rdx,rsi'}, {'address': 72684786, 'bytes': '4839ca', 'instruction': 'cmp rdx,rcx'}, {'address': 72684789, 'bytes': '722b', 'instruction': 'jb 0x4551522'}, {'address': 72684791, 'bytes': '4883f901', 'instruction': 'cmp rcx,1'}, {'address': 72684795, 'bytes': '750d', 'instruction': 'jne 0x455150a'}, {'address': 72684797, 'bytes': '31d2', 'instruction': 'xor edx,edx'}, {'address': 72684799, 'bytes': '31c0', 'instruction': 'xor eax,eax'}, {'address': 72684801, 'bytes': 'c3', 'instruction': 'ret'}, {'address': 72684802, 'bytes': 'b801000000', 'instruction': 'mov eax,1'}, {'address': 72684807, 'bytes': '31d2', 'instruction': 'xor edx,edx'}, {'address': 72684809, 'bytes': 'c3', 'instruction': 'ret'}, {'address': 72684810, 'bytes': '31c0', 'instruction': 'xor eax,eax'}, {'address': 72684812, 'bytes': '31d2', 'instruction': 'xor edx,edx'}, {'address': 72684814, 'bytes': '6690', 'instruction': 'nop'}, {'address': 72684816, 'bytes': '4889ce', 'instruction': 'mov rsi,rcx'}, {'address': 72684819, 'bytes': '48d1ee', 'instruction': 'shr rsi,1'}, {'address': 72684822, 'bytes': '4801f2', 'instruction': 'add rdx,rsi'}, {'address': 72684825, 'bytes': '4829f1', 'instruction': 'sub rcx,rsi'}, {'address': 72684828, 'bytes': '4883f901', 'instruction': 'cmp rcx,1'}, {'address': 72684832, 'bytes': '77ee', 'instruction': 'ja 0x4551510'}, {'address': 72684834, 'bytes': 'c3', 'instruction': 'ret'}], 'callees': [], 'direct_rel32_candidates': [{'address': 64416952, 'opcode': 'e8', 'target': 72684752}], 'caller_context_hex': 'be010000004889efe813287e00a80175514989d648', 'scan': {'start': 21074688, 'end_exclusive': 104794624, 'method': 'all byte positions e8/e9 followed by signed little-endian rel32'}, 'counts': {'instructions': 31, 'callees': 0, 'caller_candidates': 1, 'padding_bytes': 13}}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if records_exact_mismatch(__import__('json').loads((_packet / 'records.json').read_text())):
        raise SystemExit('records.json exact mismatch')

_exact_packet_check()
