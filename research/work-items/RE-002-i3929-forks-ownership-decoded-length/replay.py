#!/usr/bin/env python3
"""Static-only fork consumer attribution and independent Rust compiler controls.
SPDX-License-Identifier: MIT. No target or compiled probe is executed.
"""
import hashlib
import io
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, __version__ as capstone_version
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from x86_115 import Image

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LEAVES = {0x2e6b000: ('vendor', 0x64e7638), 0x2e8d2a0: ('fork', 0x64e0470)}
SITES = {0x14df954: 0x2e8d2a0, 0x172b6fa: 0x2e8d2a0,
         0x2b02fa9: 0x2e6b000, 0x2b06479: 0x2e8d2a0}
MASK_OFFSETS = [34, 59, 84, 114, 133, 144]

def sha(b):
    return hashlib.sha256(b).hexdigest()

def require(condition, message):
    if not condition:
        raise ValueError(message)

def read(im, va, size):
    off = im.offset(va)
    require(size >= 0 and im.offset(va + size - 1) == off + size - 1,
            'noncontiguous read')
    return im.blob[off:off + size]

def insns(blob, address):
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    result = list(cs.disasm(blob, address))
    require(sum(i.size for i in result) == len(blob), 'incomplete decode')
    return result

def rip(i):
    return [i.address + i.size + o.mem.disp for o in i.operands
            if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]

def compiler_object(directory, cfg=None):
    directory.mkdir()
    cmd = ['rustc', '--crate-name', 'length_model', '--edition', '2021',
           '-C', 'opt-level=3', '-C', 'overflow-checks=yes', '-C', 'lto=thin',
           '-C', 'save-temps', str(PACKET / 'model.rs'), '-o', str(directory / 'probe')]
    if cfg:
        cmd += ['--cfg', cfg]
    subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True)
    found = []
    for p in directory.glob('*.o'):
        elf = ELFFile(io.BytesIO(p.read_bytes()))
        syms = elf.get_section_by_name('.symtab')
        if syms is None:
            continue
        for sym in syms.iter_symbols():
            if 'length_model..Length' not in sym.name or not sym['st_size']:
                continue
            idx, start, size = sym['st_shndx'], sym['st_value'], sym['st_size']
            body = elf.get_section(idx).data()[start:start + size]
            relocs = []
            for sec in elf.iter_sections():
                if sec['sh_type'] != 'SHT_RELA' or sec['sh_info'] != idx:
                    continue
                table = elf.get_section(sec['sh_link'])
                for r in sec.iter_relocations():
                    off = r['r_offset'] - start
                    if not 0 <= off < size:
                        continue
                    symbol = table.get_symbol(r['r_info_sym'])
                    row = dict(offset=off, kind=r['r_info_type'], width=4,
                               addend=r['r_addend'], symbol=symbol.name)
                    require(row['kind'] in (2, 9) and row['addend'] == -4,
                            'unexpected relocation')
                    if row['kind'] == 2:
                        data = elf.get_section(symbol['st_shndx']).data()
                        at = symbol['st_value'] + row['addend'] + 4
                        sizes = {34: 5, 59: 15, 84: 16, 133: 27}
                        require(off in sizes, 'unexpected data relocation')
                        row['data_hex'] = data[at:at + sizes[off]].hex()
                    relocs.append(row)
            found.append((body, sorted(relocs, key=lambda x: x['offset'])))
    require(len(found) == 1, 'nonunique compiler body')
    return found[0]

def compare(body, relocs, target, im, address):
    require(len(body) == len(target) == 153, 'body extent')
    require([r['offset'] for r in relocs] == MASK_OFFSETS, 'mask fields')
    mask = {n for r in relocs for n in range(r['offset'], r['offset'] + r['width'])}
    differences = [i for i, (a, b) in enumerate(zip(body, target)) if a != b]
    code_bad = [i for i in differences if i not in mask]
    data_checks = []
    for r in relocs:
        off = r['offset']
        dest = address + off + 4 + struct.unpack_from('<i', target, off)[0]
        row = dict(offset=off, target_va=hex(dest), symbol=r['symbol'])
        if 'data_hex' in r:
            expected = bytes.fromhex(r['data_hex'])
            actual = read(im, dest, len(expected))
            row.update(actual_hex=actual.hex(), equal=actual == expected)
        else:
            require(dest in im.relative(), 'missing GOT relocation')
            row['helper_va'] = hex(im.relative()[dest])
        data_checks.append(row)
    return dict(raw_equal_bytes=len(target) - len(differences), total_bytes=153,
                raw_difference_offsets=differences, masked_bytes=len(mask),
                non_relocation_difference_offsets=code_bad,
                data_checks=data_checks,
                accepted=not code_bad and all(x.get('equal', True) for x in data_checks))

def owner_from_path(path):
    if path.startswith('z_forks/hyper-fork/'):
        return 'fork'
    if '/z_vendor/hyper/' in path:
        return 'vendor'
    return None

def check_owner(owner, witnesses):
    require(bool(witnesses) and all(owner_from_path(w['path']) == owner for w in witnesses),
            'consumer ownership mismatch')

def main():
    version = subprocess.check_output(['rustc', '--version'], text=True).strip()
    require(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'compiler version')
    blob = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(sha(blob) == SHA, 'target digest')
    im = Image(blob)
    # Empty seed catalogue is a lead check, never a function-boundary source.
    seeds = json.loads((ROOT / 'research/catalogue/seed-candidates.json').read_text(encoding="utf-8"))
    require(seeds['binary_sha256'] == SHA, 'seed digest')
    prior = json.loads((ROOT / 'research/work-items/RE-002-node115-zforks-thinlto-byte-matches/records.json').read_text(encoding="utf-8"))
    for address in LEAVES:
        row, = [r for r in prior['records'] if r['start'] == address]
        require(row['match_tier'] == 'high_entropy_multi_copy' and row['node115_hit_count'] == 2,
                'prior ambiguity changed')
    work = ROOT / 'work/worker47'
    work.mkdir(parents=True, exist_ok=True)
    temp = Path(tempfile.mkdtemp(prefix='decoded-length-', dir=work))
    pos, rel = compiler_object(temp / 'positive-1')
    pos2, rel2 = compiler_object(temp / 'positive-2')
    require((pos, rel) == (pos2, rel2), 'two-build mismatch')
    neg, negrel = compiler_object(temp / 'negative-sentinel', 'negative')
    lit, litrel = compiler_object(temp / 'negative-literal', 'negative_literal')
    report = dict(target_sha256=SHA, tools=dict(rustc=version, capstone=capstone_version),
                  source_sha256=sha((PACKET / 'model.rs').read_bytes()),
                  seed_items=len(seeds['items']), compiler_body_sha256=sha(pos),
                  compiler_body_hex=pos.hex(), relocations=rel, two_builds_equal=True,
                  leaves=[], consumers=[], controls={})
    for address, (owner, slot) in LEAVES.items():
        start, end = im.exact_fde(address)
        require(end == start + 153, 'target FDE extent')
        require(im.relative()[slot] == address, 'callback slot target')
        target = read(im, address, 153)
        positive = compare(pos, rel, target, im, address)
        negative = compare(neg, negrel, target, im, address)
        negative_literal = compare(lit, litrel, target, im, address)
        require(positive['accepted'] and not negative['accepted'] and not negative_literal['accepted'],
                'compiler controls failed')
        require(negative['non_relocation_difference_offsets'] == [6], 'sentinel boundary discriminator')
        require(not negative_literal['non_relocation_difference_offsets'], 'same-code literal control')
        decoded = insns(target, start)
        report['leaves'].append(dict(start=hex(start), end=hex(end), file_offset=hex(im.offset(start)),
            owner_context=owner, got_slot=hex(slot), target_sha256=sha(target),
            disassembly=[f'{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in decoded],
            positive=positive, negative_sentinel=negative, negative_literal=negative_literal))
    # Exhaustive byte-pattern prefilter for the RIP MOV/LEA and FF /2,/4 forms.
    # Every admitted hit is decoded again from its containing FDE start below.
    base, text = im.text_bytes()
    slots = {slot: address for address, (_, slot) in LEAVES.items()}
    found = {}
    pattern = rb'[\x48\x4c][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]|\xff[\x15\x25]'
    for m in re.finditer(pattern, text):
        at, n = m.start(), len(m[0])
        dest = base + at + n + 4 + struct.unpack_from('<i', text, at + n)[0]
        if dest in slots:
            found[base + at] = slots[dest]
    require(found == SITES, 'consumer frontier changed')
    for site, address in sorted(found.items()):
        start, end = im.fde(site)
        body = read(im, start, end - start)
        decoded = insns(body, start)
        instruction, = [i for i in decoded if i.address == site]
        owner, slot = LEAVES[address]
        require(instruction.mnemonic == 'mov' and rip(instruction) == [slot], 'unaligned consumer')
        witnesses = []
        for i in decoded:
            for dest in rip(i):
                if dest not in im.relative():
                    continue
                try:
                    n, line, col = struct.unpack('<QII', read(im, dest + 8, 16))
                    if not 10 <= n <= 250:
                        continue
                    path = read(im, im.relative()[dest], n).decode()
                except (ValueError, UnicodeDecodeError):
                    continue
                if owner_from_path(path):
                    witnesses.append(dict(site=hex(i.address), location=hex(dest), path=path, line=line, column=col))
        check_owner(owner, witnesses)
        # Deliberately swap otherwise byte-compatible copies: source-path evidence must reject.
        try:
            check_owner('fork' if owner == 'vendor' else 'vendor', witnesses)
        except ValueError:
            pass
        else:
            raise ValueError('swapped owner accepted')
        report['consumers'].append(dict(site=hex(site), callback=hex(address), start=hex(start), end=hex(end),
            body_sha256=sha(body), owner_context=owner, witness_count=len(witnesses),
            witnesses=witnesses[:2],
            excerpt=[f'{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in decoded if site-13 <= i.address <= site+13]))
    # Boundary model extracted from the actual CMP immediates, without executing target code.
    target = read(im, 0x2e8d2a0, 153)
    require(target[3:7] == bytes.fromhex('4883f8fe') and target[9:13] == bytes.fromhex('4883f8ff')
            and target[15:18] == bytes.fromhex('4885c0'), 'predicate bytes')
    values = [0, 1, (1 << 64)-3, (1 << 64)-2, (1 << 64)-1]
    classify = lambda v, sentinel: 'empty' if v == 0 else 'close' if v == (1<<64)-1 else 'chunked' if v == sentinel else 'numeric'
    report['controls']['boundary_cases'] = [dict(value=str(v), target_predicate=classify(v,(1<<64)-2),
       negative_predicate=classify(v,(1<<64)-3)) for v in values]
    # Check each unmasked byte and shortened/extended FDE, independent of target digest guard.
    rejected = 0
    for n in range(len(pos)):
        if any(r['offset'] <= n < r['offset']+4 for r in rel):
            continue
        changed = bytearray(pos); changed[n] ^= 1
        require(not compare(changed,rel,target,im,0x2e8d2a0)['accepted'], 'corruption accepted')
        rejected += 1
    for delta in (-1,1):
        try:
            compare(pos,rel,target[:152] if delta<0 else target+b'\0',im,0x2e8d2a0)
        except ValueError:
            pass
        else:
            raise ValueError('extent control accepted')
    report['controls'].update(unmasked_mutations_rejected=rejected, extent_mutations_rejected=2,
        swapped_owners_rejected=4, sentinel_compilers_rejected=2, same_code_wrong_literals_rejected=2)
    encoded = json.dumps(report, indent=2) + '\n'
    if '--record' in sys.argv:
        (PACKET / 'observations.json').write_text(encoded, encoding="utf-8")
    else:
        require(json.loads((PACKET/'observations.json').read_text(encoding="utf-8")) == report, 'recorded observations differ')
    print('node115', SHA)
    print('two fresh ThinLTO compiler bodies equal:', sha(pos))
    print('positive: 2/2 complete 153-byte FDEs; 129/129 non-relocation bytes per FDE')
    print('data: all four literal/template targets equal; helper identities remain outside scope')
    print('ownership: 0x2e6b000 vendor (1 consumer); 0x2e8d2a0 fork (3 consumers)')
    print('controls:', json.dumps(report['controls'],sort_keys=True))
    print('PASS: static inspection only; no captured or probe executable run')

if __name__ == '__main__':
    main()
