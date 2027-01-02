#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run at repository root; static target inspection plus independent Rust tests."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import capstone
import elftools
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE

if not __debug__:
    raise RuntimeError('Assertions must remain enabled')
BASE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha = lambda b: hashlib.sha256(b).hexdigest()
obs = json.loads((BASE / 'observations.json').read_text())
blob = Path('artifacts/node/115/hl-node').read_bytes()
if not (sha(blob) == obs['target_sha256'] == SHA):
    raise AssertionError()
elf = ELFFile(io.BytesIO(blob))
if not (elf['e_machine'] == 'EM_X86_64'):
    raise AssertionError()

def read(va, size):
    for s in elf.iter_sections():
        if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= va and va + size <= s['sh_addr'] + s['sh_size']:
            offset = s['sh_offset'] + va - s['sh_addr']
            return blob[offset:offset+size]
    raise ValueError(hex(va))

print('Target #115', SHA)
print('Capstone', capstone.__version__, 'pyelftools', elftools.__version__)
fdes = [f for f in elf.get_dwarf_info().EH_CFI_entries() if isinstance(f, FDE)]
for name, r in obs['records'].items():
    matches = [f for f in fdes if f['initial_location'] == r['va']]
    if not (len(matches) == 1):
        raise AssertionError()
    f = matches[0]
    if not (f['address_range'] == r['length'] and f.offset == r['fde_offset']):
        raise AssertionError()
    body = read(r['va'], r['length'])
    if not (sha(body) == r['sha256']):
        raise AssertionError()
    if 'hex' in r:
        if not (body.hex() == r['hex']):
            raise AssertionError()
    print(name, hex(r['va']), 'complete FDE length', r['length'], sha(body))
rel = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type'] == 8}
if not (rel[obs['got']['va']] == obs['got']['destination'] == obs['records']['slow']['va']):
    raise AssertionError()
caller = json.loads((BASE / 'caller-record.json').read_text())
if not (caller['start'] == obs['records']['caller']['va']):
    raise AssertionError()
if not (caller['target_body_sha256'] == obs['records']['caller']['sha256']):
    raise AssertionError()
edge = obs['caller_edge']
edge_bytes = read(edge['va'], 5)
if not (edge_bytes.hex() == edge['hex'] and edge_bytes[0] == 0xe8):
    raise AssertionError()
if not (edge['va'] + 5 + struct.unpack('<i', edge_bytes[1:])[0] == 0x4740f60):
    raise AssertionError()
native = read(0x4740f60, 52)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = list(md.disasm(native, 0x4740f60))
if not (sum(i.size for i in ins) == 52 and ins[-1].mnemonic == 'ret'):
    raise AssertionError()
for i in ins:
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
if not (ins[-2].mnemonic == 'jmp'):
    raise AssertionError()
if not (ins[-2].address + ins[-2].size + ins[-2].operands[0].mem.disp == obs['got']['va']):
    raise AssertionError()

def reject(fn, name):
    try:
        fn()
    except (AssertionError, ValueError):
        return
    raise AssertionError('accepted corruption: ' + name)

def compare(got, expected=native):
    if not (len(got) == len(expected) == 52):
        raise AssertionError()
    if not (got == expected):
        raise AssertionError()

flags = ['rustc', '+1.95.0', '--edition', '2024', '-C', 'opt-level=3']
print(subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).strip())
# Output is transient, inside the current authorized repository root.
with tempfile.TemporaryDirectory(prefix='w27-release-', dir=Path.cwd()) as td:
    temp = Path(td)
    obj = temp / 'candidate.o'
    subprocess.run(flags + ['--crate-type', 'lib', '--emit=obj', str(BASE / 'candidate.rs'), '-o', str(obj)], check=True)
    oe = ELFFile(io.BytesIO(obj.read_bytes()))
    section = oe.get_section_by_name('.text.release_guard')
    raw = section.data()
    rs = oe.get_section_by_name('.rela.text.release_guard')
    relocations = list(rs.iter_relocations())
    if not (len(relocations) == 1):
        raise AssertionError()
    r = relocations[0]
    if not ((r['r_offset'], r['r_info_type'], r['r_addend']) == (47, 9, -4)):
        raise AssertionError()
    if not (oe.get_section(rs['sh_link']).get_symbol(r['r_info_sym']).name == 'release_slow'):
        raise AssertionError()
    def link(got):
        linked = bytearray(raw)
        struct.pack_into('<i', linked, 47, got - 4 - (0x4740f60 + 47))
        return bytes(linked)
    linked = link(obs['got']['va'])
    compare(linked)
    print('Unlinked SHA256', sha(raw), 'raw difference offsets', [i for i, (a,b) in enumerate(zip(raw,native)) if a != b])
    print('One R_X86_64_GOTPCREL at +47 ->', hex(obs['got']['va']), 'linked SHA256', sha(linked), 'no masks')
    for i in range(52):
        corrupt = bytearray(linked); corrupt[i] ^= 1
        reject(lambda: compare(corrupt), 'candidate byte')
        corrupt_native = bytearray(native); corrupt_native[i] ^= 1
        reject(lambda: compare(linked, corrupt_native), 'target byte')
    reject(lambda: compare(linked[:-1]), 'truncated extent')
    reject(lambda: compare(linked + b'\xcc'), 'extended extent')
    reject(lambda: compare(link(obs['got']['va'] + 8)), 'wrong GOT slot')
    print('PASS: every body byte corrupted in candidate and target; both extent controls; redirected GOT')
    for token, replacement in [('data, 3,', 'data, 4,'), ('byte_add(16)', 'byte_add(8)'), ('fetch_sub(1,', 'fetch_sub(2,')]:
        text = (BASE/'candidate.rs').read_text()
        if not (text.count(token) == 1):
            raise AssertionError()
        mutant = temp/'mutant.rs'; mutant.write_text(text.replace(token, replacement))
        subprocess.run(flags + ['--crate-type', 'lib', '--emit=obj', str(mutant), '-o', str(temp/'mutant.o')], check=True)
        me = ELFFile(io.BytesIO((temp/'mutant.o').read_bytes()))
        if not (me.get_section_by_name('.text.release_guard').data() != raw):
            raise AssertionError()
        print('PASS: source mutation rejected:', token, '->', replacement)
    executable = temp/'tests'
    subprocess.run(flags + ['--test', str(BASE/'tests.rs'), '-o', str(executable)], check=True)
    subprocess.run([str(executable), '--test-threads=1'], check=True)
print('PASS: 24 branch/boundary fixtures; no captured executable run')
