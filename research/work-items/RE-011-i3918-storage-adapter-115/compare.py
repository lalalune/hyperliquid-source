#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-011 #3918. Check the complete revm loader against two unlinked builds and the runner."""
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

root, work = (Path(x).resolve() for x in sys.argv[1:])
sys.path.insert(0, str(root / 'tools'))
import re11_storage_cache_load115 as ref
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError('assertions required')

out = work / 'evidence'
out.mkdir(exist_ok=True)
start, end = 0x433bcf0, 0x433c5c9
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
# (compiler RELA offset, symbol substring, PLT32 target or GOT cell, GOT value)
edges = [
    (0x049, 'rustc_entry',         0x3ed6d80, None),
    (0x09e, 'GLOBAL_SEED_STORAGE', 0x64dfa78, 0x64ffe90),
    (0x1ae, 'GLOBAL_SEED_STORAGE', 0x64dfa78, 0x64ffe90),
    (0x2e8, 'raw_account',         0x3d48970, None),
    (0x32e, '_rjem_sdallocx',      0x64df4a0, 0x635de30),
    (0x386, 'raw_account',         0x3d48970, None),
    (0x416, 'raw_slot',            0x3d48700, None),
    (0x45b, '_rjem_sdallocx',      0x64df4a0, 0x635de30),
    (0x4dd, '8hash_one',           0x46ef2f0, None),
    (0x5dc, '8hash_one',           0x46ef2f0, None),
    (0x833, '8grow_one',           0x64e68e8, 0x43bc980),
]


def digest(b):
    return hashlib.sha256(b).hexdigest()


def unique(values):
    item, = values
    return item


def extract(variant):
    matches = []
    for f in (work / variant).glob('driver.load.load.*rcgu.o'):
        with f.open('rb') as inp:
            e = ELFFile(inp)
            assert e['e_type'] == 'ET_REL' and e['e_machine'] == 'EM_X86_64'
            symbols = e.get_section_by_name('.symtab')
            for s in symbols.iter_symbols():
                if 'sload_concrete_error' not in s.name or s['st_info']['type'] != 'STT_FUNC':
                    continue
                sec = e.get_section(s['st_shndx'])
                assert sec.name == '.text.' + s.name and s['st_value'] == 0
                assert sec['sh_size'] == s['st_size']
                rel = e.get_section_by_name('.rela' + sec.name)
                assert rel['sh_info'] == s['st_shndx'] and rel.is_RELA()
                syms = e.get_section(rel['sh_link'])
                rows = []
                for r in rel.iter_relocations():
                    rows.append(dict(offset=r['r_offset'], kind=r['r_info_type'], width=4,
                                     symbol=syms.get_symbol(r['r_info_sym']).name,
                                     addend=r['r_addend'], constant=None))
                matches.append((s.name, sec.data(), rows, digest(f.read_bytes())))
    return unique(matches)


def linked(symbol):
    with (work / 'runner').open('rb') as inp:
        e = ELFFile(inp)
        smap = {s.name: s for s in e.get_section_by_name('.symtab').iter_symbols()}
        s = smap[symbol]
        sec = e.get_section(s['st_shndx'])
        pos = s['st_value'] - sec['sh_addr']
        b = sec.data()[pos:pos + s['st_size']]
        got = {r['r_offset']: r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_info_type'] == 8}
        return b, s['st_value'], {name: s['st_value'] for name, s in smap.items()}, got


def disassembly(name, body, base):
    insns = list(cs.disasm(body, base))
    assert sum(i.size for i in insns) == len(body)
    (out / name).write_text(''.join(
        f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}\n' for i in insns), encoding="utf-8")
    return insns


def destination(body, base, offset):
    return base + offset + 4 + struct.unpack_from('<i', body, offset)[0]


def compare(b, rows, target, got):
    assert len(b) == len(target) == end - start
    mask, links = set(), []
    for r, (o, label, to, cell) in zip(rows, edges, strict=True):
        assert (r['offset'], r['kind'], r['width'], r['addend']) == (o, 4 if cell is None else 9, 4, -4)
        assert label in r['symbol'] and b[o:o+4] == bytes(4)
        assert destination(target, start, o) == to
        if cell is not None:
            assert got[to] == cell
        check = destination(runner, runner_va, o)
        resolved = check if cell is None else runner_got[check]
        assert resolved == runner_symbols[r['symbol']]
        links.append(dict(offset=o, label=label, target=hex(to), pointee=hex(cell) if cell else None,
                          runner_target=hex(check), runner_symbol_va=hex(resolved)))
        mask.update(range(o, o+4))
    assert len(mask) == 44 and len(runner) == len(b)
    for i in range(len(b)):
        if i not in mask:
            assert b[i] == target[i] == runner[i], i
    return links, sorted(mask)


def controls():
    failures = []
    for mode in ['body', 'direct', 'got', 'offset', 'kind', 'addend', 'symbol', 'extent']:
        b, rows, t, got = bytearray(raw), [dict(r) for r in rels], bytearray(target), dict(image.relative)
        if mode == 'body':
            b[0x2a0] ^= 1
        elif mode == 'direct':
            t[0x416] ^= 1
        elif mode == 'got':
            got[0x64e68e8] ^= 1
        elif mode == 'offset':
            rows[0]['offset'] += 1
        elif mode == 'kind':
            rows[0]['kind'] = 9
        elif mode == 'addend':
            rows[0]['addend'] += 1
        elif mode == 'symbol':
            rows[0]['symbol'] = rows[3]['symbol']
        else:
            b.pop()
        try:
            compare(b, rows, t, got)
        except AssertionError:
            failures.append(mode)
        else:
            raise RuntimeError('failed control ' + mode)
    return failures


def callers():
    # Enumerate RIP-relative FF /2 calls to this GOT slot, then require FDE
    # alignment of each candidate. No claim about other addressing modes.
    va = image.text['address']
    sites = []
    for hit in re.finditer(b'\xff\x15', image.code(va, image.text['size'])):
        loc = va + hit.start()
        encoded = image.code(loc, 6)
        if destination(encoded, loc, 2) != ref.LOAD_GOT:
            continue
        f = unique(f for f in fdes if f['start'] <= loc < f['end'])
        origin = f['start']
        ins = list(cs.disasm(image.code(origin, loc + 6 - origin), origin))
        assert ins[-1].address == loc and ins[-1].mnemonic == 'call'
        sites.append(dict(caller=hex(origin), site=hex(loc), raw=encoded.hex()))
    assert len(sites) == 9 and image.relative[ref.LOAD_GOT] == start
    return sites


image = ref.Image(ref.BINARY.read_bytes())
_, fdes = eh_frame_records(image.data, image.secs)
fde = unique(f for f in fdes if f['start'] == start)
assert fde['end'] == end and image.section_of(start)[0] == '.text'
target = image.code(start, end - start)
insns = disassembly('target.tsv', target, start)
dynamic = [hex(i.address) for i in insns if i.mnemonic == 'call' and i.op_str == 'qword ptr [rax]']
assert dynamic == [hex(start + 0x3b8), hex(start + 0x6a1)]
assert sum(i.mnemonic == 'call' for i in insns) == 11
symbol, raw, rels, objhash = extract('first')
assert (symbol, raw, rels, objhash) == extract('second')
runner, runner_va, runner_symbols, runner_got = linked(symbol)
links, mask = compare(raw, rels, target, image.relative)
assert all(any(i.address + i.size == start + o + 4 and
               (i.imm_size == 4 if cell is None else i.disp_size == 4)
               for i in insns) for o, _, _, cell in edges)
(out / 'bodies.bin').write_bytes(raw)
disassembly('rust.tsv', raw, 0)
_, control, before_rels, before_hash = extract('baseline')
disassembly('baseline.tsv', control, 0)
assert len(control) == 2263
paths = [
    'tools/re11_storage_cache_load115.py', 'tools/elf_index.py', 'tools/fde_extents.py',
    'research/work-items/RE-002-node115-vendored-p16-evmstate-entry/harness/Cargo.lock',
    'research/work-items/RE-012-node115-rate-reload/Cargo.lock',
    'research/work-items/RE-011-node115-evm-queries-and-readers/engine.rs',
    'research/work-items/RE-011-storage-read-115/key-vectors.tsv',
]
records = dict(
    task='RE-011 #3918', target_sha256=ref.SHA256,
    inputs={p: digest((root / p).read_bytes()) for p in paths},
    first_object_sha256=objhash, second_object_sha256=extract('second')[3],
    runner_va=hex(runner_va), runner_body_sha256=digest(runner),
    baseline=dict(size=len(control), object_sha256=before_hash, body_sha256=digest(control),
                  raw_equal=sum(a == b for a, b in zip(control, target)), relocations=before_rels),
    callers_via_0x64e6d98=callers(), dynamic_calls=dynamic, rejected=controls(),
    records=[dict(start=start, end=end, fde=fde, file_offset=image.section_of(start)[1],
                  symbol=symbol, size=len(raw), instructions=len(insns), body_sha256=digest(raw),
                  target_body_sha256=digest(target), raw_equal=sum(a == b for a, b in zip(raw, target)),
                  relocation_bytes=len(mask), compared=len(raw)-len(mask), unmasked_mismatches=0,
                  relocations=rels, destinations=links)])
(out / 'records.json').write_text(json.dumps(records, indent=2) + '\n', encoding="utf-8")
print(f'Baseline {len(control)} bytes. Two identical objects {objhash}.')
print(f'0x{start:x} to 0x{end:x}, {len(insns)} instructions, {len(raw)} bytes, '
      f'{records["records"][0]["raw_equal"]} raw equal, {len(mask)} RELA bytes, '
      f'{len(raw) - len(mask)} equal outside RELA across target, object and linked runner.')
print('9 call sites via GOT 0x64e6d98. 11 checked references. 2 dynamic drop calls unresolved.')
print('Rejected mutations:', ', '.join(records['rejected']))
