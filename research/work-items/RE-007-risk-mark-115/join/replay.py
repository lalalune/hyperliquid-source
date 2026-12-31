#!/usr/bin/env python3
"""RE-007 #3916. Static comparison of the complete #115 recursive mark bridge and join. MIT."""
import argparse
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.elf.elffile import ELFFile

sys.dont_write_bytecode = True
from build import FOLD, ROOT, HERE, HELPER, JOIN, UNITS, FLAGS, require, setup, run


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fold = load('mark_fold', FOLD/'replay.py')
prior = load('join_unwind', FOLD.parent/'RE-007-i3916-risk-ownership-join-unwind-r9/replay.py')
v = fold.v
SIZES = {HELPER: 808, JOIN: 1618}
RAW = {HELPER: 754, JOIN: 1479}
FDE_VAS = {HELPER: 0xd781c8, JOIN: 0x115b8c8}
LOCATIONS = {
    0x6445198: ('rayon/src/vec.rs', 221, 35),
    0x6440e38: ('rayon-core/src/job.rs', 230, 32),
    0x6440e50: ('rayon-core/src/job.rs', 102, 32),
    0x6450c20: ('crossbeam-deque/src/deque.rs', 64, 33),
    0x6440e68: ('rayon-core/src/sleep/counters.rs', 258, 9),
    0x6450c38: ('crossbeam-deque/src/deque.rs', 407, 29),
    0x64440b0: ('rayon/src/iter/plumbing/mod.rs', 427, 25),
}
STRINGS = {0x6020ba: b'mid > len', 0x60166f: b'internal error: entered unreachable code'}
GOT = {
    0x64e4e70: 0x5bbc210, 0x64df4a0: 0x635de30, 0x64df6b8: 0x1680e80,
    0x64e6ca0: 0x5bbebc0, 0x64e6ca8: 0x5bc0d90, 0x64df730: 0x1680e60,
    0x64e6cb0: 0x5bbbb60, 0x64df830: 0x1680c10, 0x64df848: 0x1681e40,
    0x64df870: 0x1681dc0, 0x64dfe88: 0x5bb19f0, 0x64dfe90: 0x6500090,
    0x64e6cb8: 0x5bc0aa0, 0x64df4c0: 0x1680cab,
}
# RELA offset, kind, object-symbol fragment, observed operand destination.
FIELDS = {
    HELPER: [
        (0x070, 4, '12consume_iter', 0x24e5d00),
        (0x07b, 4, '8complete', 0x229ba90),
        (0x08e, 4, 'WORKER_THREAD_STATE', 0x5bbd780),
        (0x0ae, 9, 'global_registry', 0x64e4e70),
        (0x0e3, 22, 'WORKER_THREAD_STATE', -0x488),
        (0x111, 9, 'global_registry', 0x64e4e70),
        (0x188, 4, '12join_context', JOIN),
        (0x1e3, 9, '_rjem_sdallocx', 0x64df4a0),
        (0x252, 2, 'anon.', 0x6020ba),
        (0x259, 2, 'anon.', 0x6445198),
        (0x264, 9, '9panic_fmt', 0x64df6b8),
        (0x2bf, 4, 'in_worker_cold', 0x295a450),
        (0x31f, 4, 'in_worker_cross', 0x295cf20),
    ],
    JOIN: [
        (0x0d1, 4, '6resize', 0x2d0ecc0),
        (0x106, 2, '7execute', 0x2a153d0),
        (0x1b9, 4, '6helper', HELPER),
        (0x202, 4, '3pop', 0x2d0eb60),
        (0x217, 4, '5steal', 0x2d0eef0),
        (0x2a1, 9, 'resume_unwinding', 0x64e6ca0),
        (0x393, 4, '6helper', HELPER),
        (0x3bc, 9, '_rjem_sdallocx', 0x64df4a0),
        (0x44c, 9, '_rjem_sdallocx', 0x64df4a0),
        (0x497, 9, 'wake_any_threads', 0x64e6ca8),
        (0x4a3, 2, 'anon.', 0x60166f),
        (0x4aa, 2, 'anon.', 0x6440e38),
        (0x4b5, 9, '5panic', 0x64df730),
        (0x4cb, 9, 'wait_until_cold', 0x64e6cb0),
        (0x4d7, 2, 'anon.', 0x6440e50),
        (0x4dd, 9, 'unwrap_failed', 0x64df830),
        (0x4e9, 2, 'anon.', 0x6450c20),
        (0x4ef, 9, 'panic_const_sub_overflow', 0x64df848),
        (0x4fb, 2, 'anon.', 0x6440e68),
        (0x501, 9, 'panic_const_sub_overflow', 0x64df848),
        (0x50d, 2, 'anon.', 0x6450c38),
        (0x513, 9, 'panic_const_mul_overflow', 0x64df870),
        (0x51f, 2, 'anon.', 0x64440b0),
        (0x525, 9, 'panic_const_sub_overflow', 0x64df848),
        (0x55c, 9, '_rjem_sdallocx', 0x64df4a0),
        (0x56b, 9, 'rust_panic_cleanup', 0x64dfe88),
        (0x575, 9, 'GLOBAL_PANIC_COUNT', 0x64dfe90),
        (0x582, 23, 'LOCAL_PANIC_COUNT', -0x460),
        (0x58a, 23, 'LOCAL_PANIC_COUNT', -0x458),
        (0x59f, 9, 'join_recover_from_panic', 0x64e6cb8),
        (0x5bd, 4, '9JobResult', 0x29ea530),
        (0x5c9, 4, '10LinkedList', 0x2e4bc60),
        (0x5db, 4, '8StackJob', 0x29e0d90),
        (0x5e3, 9, 'panic_in_cleanup', 0x64df4c0),
        (0x5e9, 9, 'panic_in_cleanup', 0x64df4c0),
        (0x5f9, 4, '_Unwind_Resume', 0x63f0a50),
        (0x600, 9, '_rjem_sdallocx', 0x64df4a0),
    ],
}


def decode(t, va):
    require(t.fde_extent(va) == SIZES[va] and t._fdes[0][va] == FDE_VAS[va], 'wrong full extent')
    body = t.read(va, SIZES[va])
    ins = {i.address: i for i in prior.m.MD.disasm(body, va)}
    require(len(ins) == (192 if va == HELPER else 360) and sum(i.size for i in ins.values()) == len(body),
            'incomplete disassembly')
    for i in ins.values():
        if i.mnemonic.startswith('j') and i.operands[0].type == prior.X86_OP_IMM:
            require(i.operands[0].imm in ins, 'branch not on an instruction boundary')
    with v.TARGET.open('rb') as handle:
        elf = ELFFile(handle)
        section = elf.get_section_by_name('.eh_frame')
        cfi = CallFrameInfo(io.BytesIO(section.data()), section['sh_size'], section['sh_addr'],
                            elf.get_dwarf_info().structs, for_eh_frame=True)
        f = cfi._parse_entry_at(FDE_VAS[va] - section['sh_addr'])
        require((f['initial_location'], f['address_range']) == (va, SIZES[va]), 'wrong FDE')
        if va == HELPER:
            require(f.lsda_pointer is None, 'unexpected bridge LSDA')
            return ins, None, None
        require(f.lsda_pointer == 0x243f84, 'wrong join LSDA')
        rows, raw, actions = prior.parse_lsda(v.data_at(t, f.lsda_pointer, 256), va, ins)
        require(len(rows) == 19 and len(raw) == 129, 'unexpected action table')
        return ins, raw, dict(va=hex(f.lsda_pointer), rows=rows, action_offset=actions, raw=raw.hex())


def worker_tls(accessor, displacement):
    """The generic worker getter and direct TLS use must select the same word."""
    ins = list(prior.m.MD.disasm(accessor, 0))
    require(len(ins) == 3 and [(i.mnemonic, i.size) for i in ins] ==
            [('mov', 9), ('lea', 7), ('ret', 1)] and
            ins[0].op_str == 'rax, qword ptr fs:[0]' and
            ins[1].op_str == f'rax, [rax - {-displacement:#x}]', 'worker TLS accessor')


def got(t):
    section = t.secs['.rela.dyn']
    found = {}
    for i in range(section['offset'], section['offset'] + section['size'], 24):
        addr, kind, addend = struct.unpack_from('<QQq', t.blob, i)
        if addr in GOT:
            require(kind == 8 and addr not in found and v.data_at(t, addr, 8) == bytes(8),
                    'invalid GOT slot')
            found[addr] = addend
    require(found == GOT, 'GOT addend or slot mismatch')
    return found


def operand(body, va, off, kind):
    value, = struct.unpack_from('<i', body, off)
    return value if kind in (22, 23) else va + off + 4 + value


def bind(t, va, body, rows, slots):
    refs = []
    if va == HELPER:
        require(t.fde_extent(0x5bbd780) == 17, 'worker TLS getter extent')
        worker_tls(t.read(0x5bbd780, 17), operand(body, va, 0xe3, 22))
    for row, (off, kind, fragment, dest) in zip(rows, FIELDS[va], strict=True):
        add = dest + 0x460 if kind == 23 else -4
        require((row['offset'], row['kind'], row['width'], row['addend']) == (off, kind, 4, add)
                and fragment in row['symbol'], f'unexpected object operand +{off:#x}')
        require(operand(body, va, off, kind) == dest, 'redirected field')
        ref = dict(offset=off, target=hex(dest))
        if kind == 9:
            ref['relative'] = hex(slots[dest])
        if dest in LOCATIONS:
            path, line, col = v.target_location(t, dest)
            require((path.split('z_vendor/')[-1], line, col) == LOCATIONS[dest], 'wrong panic location')
            ref['location'] = LOCATIONS[dest]
        if dest in STRINGS:
            text = STRINGS[dest]
            require(v.data_at(t, dest, len(text)) == text, 'wrong panic text')
            ref['text'] = text.decode()
        refs.append(ref)
    return refs


def linked(elf, start, size, lsda, va):
    def read(addr, n):
        off, = elf.address_offsets(addr, n)
        elf.stream.seek(off)
        return elf.stream.read(n)

    fde, = (d for d in elf.get_dwarf_info().EH_CFI_entries()
            if isinstance(d, FDE) and d['initial_location'] == start)
    require(fde['address_range'] == size == SIZES[va], 'rebuilt symbol/FDE disagreement')
    if lsda is None:
        require(fde.lsda_pointer is None, 'unexpected linked LSDA')
    else:
        require(read(fde.lsda_pointer, len(lsda)) == lsda, 'object and linked LSDA mismatch')
    body = read(start, size)
    if va == HELPER:
        worker_tls(read(operand(body, start, 0x8e, 4), 17), operand(body, start, 0xe3, 22))
    relative = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                if r['r_info_type'] == 8 and r['r_info_sym'] == 0}
    for off, kind, _, dest in FIELDS[va]:
        if dest not in STRINGS and dest not in LOCATIONS:
            continue
        addr = operand(body, start, off, kind)
        if dest in STRINGS:
            text = STRINGS[dest]
            require(read(addr, len(text)) == text, 'rebuilt panic text')
            continue
        _, n, line, col = struct.unpack('<QQII', read(addr, 24))
        require(0 < n < 4096, 'rebuilt location path length')
        path = read(relative[addr], n).decode()
        file, ln, cl = LOCATIONS[dest]
        dep, rest = file.split('/', 1)
        version = {'rayon': '1.10.0', 'rayon-core': '1.12.1', 'crossbeam-deque': '0.8.5'}[dep]
        require(path.endswith(f'/{dep}-{version}/{rest}') and (ln, cl) == (line, col),
                f'rebuilt panic location at +{off:#x}')


def extract(objects, executable, va):
    hits = []
    for path in objects:
        data = path.read_bytes()
        for name, (body, rows) in v.functions(data).items():
            if not all(token in name for token in ('6helper', '13DrainProducer', '17FilterMapConsumer', '4pick')):
                continue
            if va == JOIN:
                if not name.startswith('_RNCNCINvNtCs') or '12join_context' not in name:
                    continue
            elif not name.startswith('_RINvNvNtNtCs') or '12join_context' in name:
                continue
            obj = ELFFile(io.BytesIO(data))
            section = obj.get_section_by_name('.gcc_except_table.' + name)
            lsda = section.data() if section is not None else None
            hits.append((name, body, rows, lsda))
    require(len(hits) == 1, f'expected one compiler object for {va:#x}, got {len(hits)}')
    name, body, rows, lsda = hits[0]
    with executable.open('rb') as stream:
        elf = ELFFile(stream)
        symbol, = (s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name == name)
        require(symbol['st_size'] == len(body), 'truncated object')
        linked(elf, symbol['st_value'], symbol['st_size'], lsda, va)
    for row in rows:
        if row['kind'] == 22:
            row['relaxation'] = 'gottpoff-ie-le'
        if row['kind'] == 23:
            row['tls_offset'] = -0x460
    return name, body, rows, lsda


def controls(t, va, built, rows, slots, raw, ins):
    target = t.read(va, len(built))
    mask = v.strip(rows)
    for off, kind, *_ in FIELDS[va]:
        bad = bytearray(target)
        bad[off] ^= 1
        try:
            bind(t, va, bad, rows, slots)
        except ValueError as exc:
            reason = 'worker TLS accessor' if kind == 22 else 'redirected field'
            require(str(exc) == reason, 'wrong rejection')
        else:
            raise ValueError('redirected field accepted')
    edits = (0x05, 0x103, 0x24f, 0x2d1) if va == HELPER else (0x05, 0x562, 0x564, 0x5b4)
    for index in edits:
        bad = bytearray(built)
        bad[index] ^= 1
        result = v.bp.compare(bad, target, mask)
        require(result['non_relocation_difference_offsets'] == [index], 'wrong instruction rejection')

    def reject(fn):
        try:
            fn()
        except (AssertionError, IndexError, ValueError):
            return
        raise ValueError('corrupt evidence accepted')

    reject(lambda: v.bp.compare(built[:-1], target, mask))
    reject(lambda: v.bp.compare(built, target, mask + mask[:1]))
    reject(lambda: t.fde_extent(va+1))
    bad = bytearray(target)
    bad[0xe2 if va == HELPER else 0x582] ^= 1
    reject(lambda: v.bp.compare(built, bad, mask))
    if va == JOIN:
        reject(lambda: prior.parse_lsda(raw[:-1], va, ins))
        altered = bytearray(raw)
        altered[5] ^= 1
        reject(lambda: prior.parse_lsda(altered, va, ins))
    return dict(target_referents=len(rows), instructions=len(edits), extent_mask_start=3,
                tls=1, lsda=2 if va == JOIN else 0)


def record(t, va, result, slots, offset):
    name, built, rows, lsda = result
    ins, raw, exception = decode(t, va)
    require(len(built) == SIZES[va], 'wrong compiler extent')
    if va == JOIN:
        require(lsda == raw + bytes(3), 'join LSDA mismatch')
        exception['object_padding'] = 3
    else:
        require(lsda is None, 'unexpected bridge LSDA')
    target = t.read(va, len(built))
    comparison = v.bp.compare(built, target, v.strip(rows))
    require(comparison['relocation_qualified'] and comparison['raw_equal_bytes'] == RAW[va],
            'unmasked body difference')
    refs = bind(t, va, target, rows, slots)
    tests = controls(t, va, built, rows, slots, raw, ins)
    print(f'PASS {va:#x}..{va+len(built):#x} {len(ins)} instructions {RAW[va]}/{len(built)} raw, '
          f"{comparison['equal_non_relocation_bytes']}/{comparison['non_relocation_bytes']} outside "
          f'{len(rows)} checked fields, LSDA {len(raw or b"")} bytes')
    print('PASS controls', tests)
    return dict(start=va, end=va+len(built), fde_va=hex(FDE_VAS[va]), instructions=len(ins),
                target_body_sha256=v.sha(target), source_body_sha256=v.sha(built), source_offset=offset,
                codegen_units=UNITS[va], symbol=name, relocations=rows, references=refs,
                lsda=exception, controls=tests, **comparison)


def comparable(data):
    """Compare raw records modulo checkout-specific compiler names only."""
    doc = json.loads(data)
    rust = []
    for record in doc['records']:
        for entry in [record, *record['relocations']]:
            symbol = entry['symbol']
            if 'anon.' in symbol:
                match = re.fullmatch(r'((?:\.data\.rel\.ro\.\.L|\.rodata\.\.L)?anon\.)'
                                     r'[0-9a-f]{32}\.[0-9]+(?:\.llvm\.[0-9]+)?', symbol)
                require(match, 'anonymous location class')
                entry['symbol'] = match[1]
            elif symbol not in ('_Unwind_Resume', '_rjem_sdallocx'):
                match = re.fullmatch(r'(\.text\.(?:unlikely\.)?)?(_R.+)', symbol)
                require(match, 'unexpected symbol class')
                rust.append((entry, match[1] or '', match[2]))
    names = subprocess.check_output(['c++filt', '-s', 'rust', *[r[2] for r in rust]], text=True).splitlines()
    for (entry, prefix, mangled), decoded in zip(rust, names, strict=True):
        require(decoded != mangled and '[' in decoded, 'Rust v0 demangler required')
        entry['symbol'] = prefix + re.sub(r'\[[0-9a-f]{1,16}\]', '', decoded)
    return doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true', help='regenerate this subpacket only')
    args = ap.parse_args()
    require(__debug__, 'reader requires assertions')
    os.chdir(ROOT)
    require(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip() == fold.RUST, 'wrong rustc')
    t = v.Target()
    require(v.sha(t.blob) == fold.SHA, 'wrong artifact')
    print('RE-007 #3916', FOLD.name, 'bridge and join, Linux x86-64 #115', fold.SHA)
    print('Base', fold.BASE, fold.RUST, 'Python', sys.version.split()[0], 'Capstone', capstone.__version__,
          'pyelftools', elftools.__version__)
    print('CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1 RUSTFLAGS=', FLAGS)
    print('Baseline 565/808 and 1218/1618, no aligned credit')
    slots = got(t)
    (ROOT/'work').mkdir(exist_ok=True)
    builds = []
    with tempfile.TemporaryDirectory(dir=os.getenv('MARK_TMPDIR', ROOT/'work'), prefix='risk-mark-join-') as tmp:
        code = setup(Path(tmp))
        for n in range(2):
            dest = Path(tmp)/str(n)
            result = {}
            for va in (JOIN, HELPER):
                objects = run(code, dest, va)
                result[va] = extract(objects, dest/'release/mark_collect', va)
                print('Build', n+1, hex(va), 'SHA-256', v.sha(result[va][1]))
            builds.append(result)
        require(builds[0] == builds[1], 'two clean builds disagree')
        run(code, dest, JOIN, test=True)
    records, bodies = [], b''
    for va in (HELPER, JOIN):
        result = builds[0][va]
        records.append(record(t, va, result, slots, len(bodies)))
        bodies += result[1]
    doc = dict(task='RE-007', issue=3916, component='risk', release=115, target_sha256=fold.SHA,
               reference=fold.BASE, compiler=fold.RUST, flags=FLAGS, records=records)
    encoded = (json.dumps(doc, indent=2, sort_keys=True) + '\n').encode()
    for file, data in ((HERE/'bodies.bin', bodies), (HERE/'records.json', encoded)):
        if args.write:
            file.write_bytes(data)
        prior_data = file.read_bytes()
        if file.name == 'records.json':
            require(comparable(data) == comparable(prior_data), 'stale records')
        else:
            require(data == prior_data, 'stale compiler bodies')
    print('PASS two clean builds, both complete FDEs, 50 operands, 14 GOT slots and 19 join LSDA rows')


if __name__ == '__main__':
    main()
