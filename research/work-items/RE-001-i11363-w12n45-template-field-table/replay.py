#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static #115 comparison. Runs only independently built Rust tests, never target code."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

P = Path(__file__).resolve().parent
INPUTS = json.loads((P / 'inputs.json').read_text(encoding="utf-8"))
CODE, TABLE, PREFIX, SUFFIX = 0x3b53fb0, 0x7adc04, 0x452d00, 0x4515c0
FLAGS = ['--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort', '-C', 'codegen-units=1']

def sha(b):
    return hashlib.sha256(b).hexdigest()

def run(args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT)

def same(actual, expected):
    if actual != expected:
        raise ValueError('extent or byte mismatch')

def rejects(fn):
    try:
        fn()
    except (ValueError, AssertionError, struct.error):
        return
    raise AssertionError('negative control was accepted')

def build_link(source, out):
    run(['rustc', '+1.95.0', *FLAGS, '--crate-type=lib', '--emit=obj', str(source), '-o', str(out)])
    e = ELFFile(io.BytesIO(out.read_bytes()))
    text = e.get_section_by_name('.text.template_field')
    table = e.get_section_by_name('.rodata.template_field')
    assert text['sh_size'] == 165 and table['sh_size'] == 68
    syms = e.get_section_by_name('.symtab')
    symbol = syms.get_symbol_by_name('template_field')[0]
    assert symbol['st_size'] == 165 and symbol['st_value'] == 0
    named = {s.name: s for s in syms.iter_symbols() if s.name}
    linked, raw, relocations = {}, {}, []
    placements = {'.text.template_field': CODE, '.rodata.template_field': TABLE,
                  '.LCPI0_0': PREFIX, '.LCPI0_1': SUFFIX}
    for label, sec, address in [('dispatch', text, CODE), ('jump_table', table, TABLE)]:
        b = bytearray(sec.data())
        raw[label] = bytes(b)
        rs = e.get_section_by_name('.rela' + sec.name)
        assert rs is not None
        seen = []
        for rel in rs.iter_relocations():
            assert rel['r_info_type'] == 2  # R_X86_64_PC32: S + A - P
            sym = syms.get_symbol(rel['r_info_sym'])
            name = sym.name or e.get_section(sym['st_shndx']).name
            assert name in placements
            off, addend = rel['r_offset'], rel['r_addend']
            assert 0 <= off <= len(b)-4 and off not in seen
            seen.append(off)
            value = placements[name] + addend - (address + off)
            struct.pack_into('<i', b, off, value)
            relocations.append(dict(region=label, offset=off, symbol=name, addend=addend,
                                    symbol_va=placements[name], place_va=address+off, value=value))
        assert sorted(seen) == ([17,120,128] if label == 'dispatch' else list(range(0,68,4)))
        linked[label] = bytes(b)
    for label, symbol in [('name_prefix', '.LCPI0_0'), ('name_suffix', '.LCPI0_1')]:
        sym = named[symbol]
        sec = e.get_section(sym['st_shndx'])
        start = sym['st_value']
        linked[label] = sec.data()[start:start+16]
        assert len(linked[label]) == 16
    return linked, raw, relocations

def main():
    target = Path.cwd() / INPUTS['target_path']
    blob = target.read_bytes()
    assert sha(blob) == INPUTS['target_sha256']
    e = ELFFile(io.BytesIO(blob))
    expected = {}
    for region in INPUTS['regions']:
        sec = e.get_section_by_name(region['section'])
        va, n = region['va'], region['length']
        assert sec['sh_addr'] <= va and va+n <= sec['sh_addr']+sec['sh_size']
        off = sec['sh_offset']+va-sec['sh_addr']
        assert off == region['file_offset']
        b = blob[off:off+n]
        same(b, bytes.fromhex(region['hex']))
        assert sha(b) == region['sha256']
        expected[region['name']] = b
    # Parse actual .eh_frame, not just the retained FDE-index row.
    found = [f for f in e.get_dwarf_info().EH_CFI_entries()
             if isinstance(f,FDE) and f['initial_location'] == CODE]
    assert len(found) == 1 and found[0]['address_range'] == 165
    assert e.get_section_by_name('.eh_frame')['sh_addr']+found[0].offset == int(INPUTS['fde']['fde_va'],16)
    # Table targets must be instruction boundaries in this complete FDE.
    insns = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(expected['dispatch'], CODE))
    assert sum(i.size for i in insns) == 165
    starts = {i.address for i in insns}
    entries = []
    paths = {2:(CODE+30,'id',0),4:(CODE+87,'role',1),13:(CODE+46,'keywordToHint',3),18:(CODE+104,'nameAndDescription',2)}
    for i, delta in enumerate(struct.unpack('<17i', expected['jump_table'])):
        length = i+2
        destination, literal, tag = paths.get(length, (CODE+147,None,4))
        assert TABLE+delta == destination and destination in starts
        entries.append(dict(length=length,delta=delta,target_va=destination,literal=literal,result_field=tag))
    scratch = P / '.scratch'
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='replay-', dir=scratch) as td:
        td = Path(td)
        first, raw, relocs = build_link(P/'dispatch.rs',td/'first.o')
        second, _, relocs2 = build_link(P/'dispatch.rs',td/'second.o')
        assert first == second and relocs == relocs2
        reports = []
        corruption_count = 0
        extent_count = 0
        for region in INPUTS['regions']:
            label = region['name']
            actual, want = first[label], expected[label]
            same(actual,want)
            for i in range(len(actual)):
                changed = bytearray(actual);changed[i] ^= 1
                rejects(lambda: same(bytes(changed),want))
                corruption_count += 1
            for changed in (actual[:-1],actual+b'\0'):
                rejects(lambda: same(changed,want));extent_count += 1
            reports.append(dict(region=label,length=len(actual),linked_sha256=sha(actual),
                                equal=True,linked_hex=actual.hex(),
                                raw_mismatch_offsets=[i for i,(a,b) in enumerate(zip(raw.get(label,actual),want)) if a!=b]))
        # Wrong binding for each relocation, plus invalid table targets, must fail.
        for r in relocs:
            changed = bytearray(first[r['region']])
            struct.pack_into('<i',changed,r['offset'],r['value']+1)
            rejects(lambda: same(bytes(changed),expected[r['region']]))
        for entry in entries:
            assert entry['target_va']+1 not in {CODE+30,CODE+87,CODE+46,CODE+104,CODE+147}
        # Compile a wrong source mapping to demonstrate that the comparator rejects
        # semantic changes before accepting a table/code pair.
        mutant = td/'wrong.rs'
        mutant.write_text((P/'dispatch.rs').read_text(encoding="utf-8").replace('"role" => 1','"role" => 7'), encoding="utf-8")
        wrong, _, _ = build_link(mutant,td/'wrong.o')
        rejects(lambda: same(wrong['dispatch'],expected['dispatch']))
        tests = td/'tests'
        run(['rustc','+1.95.0','--edition=2021','--test','-C','opt-level=3',str(P/'dispatch.rs'),'-o',str(tests)])
        test_log = run([str(tests),'--test-threads=1'])
        assert '2 passed' in test_log
        # Save no build files as evidence; stdout is the raw replay result.
        print(json.dumps(dict(target_sha256=INPUTS['target_sha256'],
            rustc=run(['rustc','+1.95.0','--version','--verbose']).strip(),
            fde_start=CODE,fde_length=165,two_builds_equal=True,
            comparisons=reports,relocations=relocs,entries=entries,
            byte_corruption_controls=corruption_count,extent_controls=extent_count,
            wrong_binding_controls=len(relocs),wrong_source_control=True,
            rust_tests=test_log,captured_binary_executed=False,normalization_masks=[]),indent=2))

if __name__ == '__main__':
    main()
