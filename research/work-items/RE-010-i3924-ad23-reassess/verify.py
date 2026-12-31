#!/usr/bin/env python3
"""RE-010 #3924, reassess_fees. Read the pinned ELF as data only."""
import argparse
import csv
import json
import platform
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
from capstone import x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
P = HERE.relative_to(ROOT)
SHARD = ROOT / 'research/byte-windows/action-dispatch-ad23-reassess.json'
INVENTORY = HERE.parent / 'RE-010-node115-action-entry-inventory/entries.tsv'
CASES = Path('research/work-items/RE-004-i3913-daily-ledger-settlement/cases.tsv')
FIXTURES = '4529425956a20a15bfa0d4668003c014e16ff27eb7cc8c9185f67e01a3d71b0f'
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as frames
from byte_progress import compare, digest, loads_evidence, require

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
REV = '59807616e1fa2540724bfbac14d7976d7e4a3860'
HOST = 'x86_64-unknown-linux-gnu'
# start, complete size, decoded instruction count, wrapper, call displacement, prior time
COPIES = {
    'central': (0x2bed270, 2610, 572, 0x2c116b0, 0x3e8, 0x5ff7b8),
    'timed': (0x54c7b10, 3067, 650, 0x5528ee0, 0x740, 0x924f14),
    'recording': (0x54c6f10, 3067, 650, 0x552f1f0, 0x740, 0x924f14),
}
GOT = {
    0x64df4a0: 0x635de30, 0x64e4ea8: 0x4524e40, 0x64df4c0: 0x1680cab,
    0x64df520: 0x1681da0, 0x64df620: 0x1680cbf,
}
LOCATIONS = {
    0x6493948: ('l1/src/qtys/impl_ntl.rs', 682, 1),
    0x6487460: ('l1/src/qtys/mod.rs', 835, 1),
    0x649e948: ('indexmap/src/map/core.rs', 59, 35),
    0x649eb38: ('hashbrown-0.15.2/src/raw/mod.rs', 1886, 29),
    0x649eb08: ('hashbrown-0.15.2/src/raw/mod.rs', 88, 9),
    0x649eb20: ('hashbrown-0.15.2/src/raw/mod.rs', 89, 9),
    0x64b0f90: ('indexmap/src/map/core/entry.rs', 202, 26),
}
# Addresses are independent of the object. Only actual relocation fields can be placed.
# Each row gives the four-byte field start, not the instruction start.
def plan(copy):
    def direct(i, name, dest):
        return i, 4, name, dest

    def slot(i, name, dest):
        return i, 9, name, dest

    def loc(i, dest):
        return i, 2, 'rel.ro.', dest

    def report(i):
        return slot(i, 'report_overflow', 0x64e4ea8)

    def free(i):
        return slot(i, '_rjem_sdallocx', 0x64df4a0)

    def advance(i):
        return direct(i, '10dying_next17h', 0x24432e0 if copy == 'central' else 0x51dcf80)

    def end(drop, resume, panic):
        return [direct(drop, 'drop_in_place$LT$trial..Owned', 0x2c94b90 if copy == 'central' else 0x562f7c0),
                direct(resume, '_Unwind_Resume', 0x63f0a50), slot(panic, 'panic_in_cleanup', 0x64df4c0)]

    if copy == 'central':
        return [
            direct(0xd7, '6search17h', 0x45547e0), direct(0x1d8, '7primary17h', 0x22f06c0),
            direct(0x259, '6market17h', 0x276d1d0), loc(0x28e, 0x6493948), report(0x299),
            loc(0x2bb, 0x6493948), report(0x2c3), direct(0x34c, '6gather17h', 0x2d55bf0),
            advance(0x47e), direct(0x5c4, '11fingerprint17h', 0x2b6e540), direct(0x618, '4find17h', 0x26fe590),
            direct(0x68e, '10or_default17h', 0x26f6360), direct(0x71b, '12entry_tokens17h', 0x3cd7aa0),
            direct(0x728, '9or_tokens17h', 0x3f14bc0), loc(0x778, 0x6487460), report(0x77e),
            loc(0x79d, 0x6487460), report(0x7a3), free(0x7ec), free(0x890), free(0x8b5),
            advance(0x8cc), advance(0x8f7), free(0x935), direct(0x957, '12entry_credit17h', 0x2dbaf90),
            direct(0x95f, '9or_credit17h', 0x24247b0), free(0x9c6), loc(0x9cf, 0x6487460), report(0x9da),
            free(0xa16), *end(0xa20, 0xa28, 0xa2e),
        ]
    return [
        direct(0xdd, '6search17h', 0x45547e0), direct(0x1d1, '7primary17h', 0x5b012a0),
        loc(0x21e, 0x6493948), direct(0x259, '6market17h', 0x5b015a0), report(0x293),
        loc(0x2ab, 0x6493948), loc(0x2c4, 0x6493948), report(0x2cc),
        direct(0x35d, '6select17h', 0x5b33d50 if copy == 'timed' else 0x5b33240),
        direct(0x36d, '9construct17h', 0x4dbfd70), loc(0x411, 0x649e948), advance(0x4a6),
        direct(0x5d1, '11fingerprint17h', 0x4ef4560), direct(0x792, '12entry_tokens17h', 0x3cd7aa0),
        direct(0x79a, '9or_tokens17h', 0x3f14bc0), loc(0x7f7, 0x6487460), report(0x7fd),
        direct(0x8cd, '13insert_unique17h', 0x4ef4ce0), loc(0x904, 0x6487460), report(0x90a),
        free(0x953), free(0x9f2), free(0xa17), advance(0xa2e), advance(0xa57), free(0xa95),
        direct(0xaba, '12entry_credit17h', 0x4dc0cd0), direct(0xac2, '9or_credit17h', 0x4da6840),
        free(0xb34), loc(0xb42, 0x649eb38), slot(0xb4c, 'panic_const_add_overflow', 0x64df520),
        loc(0xb55, 0x6487460), report(0xb60), loc(0xb7d, 0x649eb08), loc(0xb86, 0x649eb20),
        loc(0xb97, 0x64b0f90), slot(0xbb0, 'panic_bounds_check', 0x64df620), free(0xbdf),
        *end(0xbe9, 0xbf1, 0xbf7),
    ]


def read(image, name, address, n):
    sec = image.secs[name]
    off = image._offset(name, address)
    require(n >= 0 and off + n <= sec['offset'] + sec['size'], 'read outside ' + name)
    return image.data[off:off+n]


def instructions(image, start):
    size = image.fdes[start]['end'] - start
    data = image.body(start, size)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    code = list(cs.disasm(data, start))
    require(sum(i.size for i in code) == size, f'incomplete decode {start:#x}')
    return code


def route(image, copy):
    start, size, _, wrapper, offset, last = COPIES[copy]
    with INVENTORY.open() as f:
        r, = [r for r in csv.DictReader(f, delimiter='\t') if r['copy'] == copy and r['index'] == '64']
    require(r['variant'] == 'reassess_fees' and int(r['wrapper_va'], 16) == wrapper and
            int(r['wrapper_bytes']) == image.fdes[wrapper]['end'] - wrapper and
            int(r['handler_va'], 16) == start and int(r['handler_bytes']) == size, 'inventory mismatch')
    code = instructions(image, wrapper)
    pos, = [n for n, i in enumerate(code) if i.mnemonic == 'call' and i.operands[0].type == x86.X86_OP_IMM
            and i.operands[0].imm == start]
    load, state, call, result = code[pos-2:pos+2]
    require(call.address == wrapper + offset and load.mnemonic == 'lea' and
            load.operands[0].reg == x86.X86_REG_RSI and load.operands[1].mem.base == x86.X86_REG_RIP and
            load.address + load.size + load.operands[1].mem.disp == last, 'wrapper prior time')
    require(state.mnemonic == 'mov' and state.operands[0].reg == x86.X86_REG_RDI and
            state.operands[1].reg == (x86.X86_REG_R14 if copy == 'central' else x86.X86_REG_RBX) and
            result.mnemonic == 'mov' and result.operands[0].reg == x86.X86_REG_AL and
            result.operands[1].imm == 14, 'wrapper arguments or result')
    prior = read(image, '.rodata', last, 12)
    require(struct.unpack('<iII', prior) == (0xf6401a, 0, 0), 'prior time bytes')
    return dict(wrapper=hex(wrapper), call=hex(call.address), prior=hex(last), prior_hex=prior.hex(),
                path_hex=b''.join(i.bytes for i in code[pos-2:pos+2]).hex())


def inspect_targets(image, copy):
    start, size, count, *_ = COPIES[copy]
    require(image.fdes[start]['end'] == start + size, 'complete FDE')
    code = instructions(image, start)
    require(len(code) == count, 'instruction count')
    by_pc = {i.address for i in code}
    actual = []
    for i in code:
        if i.group(capstone.CS_GRP_JUMP):
            require(i.operands[0].type == x86.X86_OP_IMM and i.operands[0].imm in by_pc, 'local edge')
        if i.mnemonic == 'call' and i.operands[0].type == x86.X86_OP_IMM:
            require(i.imm_size == 4, 'direct call width')
            va = i.operands[0].imm
            require(va in image.fdes or va == 0x63f0a50, 'callee boundary')
            actual.append((i.address - start + i.imm_offset, 4, va))
        for p in i.operands:
            if p.type != x86.X86_OP_MEM or p.mem.base != x86.X86_REG_RIP:
                continue
            require(i.disp_size == 4 and i.mnemonic in ('lea', 'call'), 'unexpected RIP reference')
            actual.append((i.address - start + i.disp_offset, 2 if i.mnemonic == 'lea' else 9,
                           i.address + i.size + p.mem.disp))
    require(actual == [(o, k, va) for o, k, _, va in plan(copy)], 'target operand map ' + copy)
    return [dict(offset=off, kind=kind, target=hex(va)) for off, kind, va in actual]


def bindings(image):
    got = {}
    for addr, fn in GOT.items():
        require(image.slots.get(addr) == hex(fn) and fn in image.fdes, 'GOT referent')
        require(read(image, '.got', addr, 8) == bytes(8), 'unrelocated GOT word')
        got[hex(addr)] = hex(fn)
    ins = read(image, '.plt', 0x63f0a50, 6)
    require(ins[:2] == b'\xff\x25', 'resume PLT')
    slot = 0x63f0a56 + struct.unpack_from('<i', ins, 2)[0]
    sec = image.secs['.rela.plt']
    rels = read(image, '.rela.plt', sec['address'], sec['size'])
    (info, addend), = [(info, addend) for place, info, addend in struct.iter_unpack('<QQq', rels) if place == slot]
    name = list(image._symtab('.dynsym', '.dynstr'))[info >> 32][0]
    require(slot == 0x64ee178 and info & 0xffffffff == 7 and addend == 0 and name == '_Unwind_Resume', 'PLT symbol')
    locs = {}
    for va, (suffix, line, col) in LOCATIONS.items():
        raw = read(image, '.data.rel.ro', va, 24)
        path = int(image.slots[va], 16)
        ptr, n, row, column = struct.unpack('<QQII', raw)
        text = read(image, '.rodata', path, n)
        require(ptr == 0 and text.endswith(suffix.encode()) and (row, column) == (line, col), 'panic location')
        locs[hex(va)] = dict(raw_hex=raw.hex(), source_va=hex(path), source_sha256=digest(text),
                            suffix=suffix, line=line, column=col)
    return dict(got=got, locations=locs, resume=dict(plt='0x63f0a50', slot=hex(slot), symbol=name))


def frame_data(frame):
    result = {f: v.hex() if isinstance(v, bytes) else v for f, v in frame.items()
              if f in (*frames.FIELDS, 'sites', 'filters')}
    return json.loads(json.dumps(result, sort_keys=True))


def match_unwind(a, b):
    for field in (*frames.FIELDS, 'sites', 'filters'):
        if field == 'cfa':
            require(frames.trimmed(bytes.fromhex(a[field])) == frames.trimmed(bytes.fromhex(b[field])),
                    'call frame instructions')
        else:
            require(a[field] == b[field], 'unwind mismatch ' + field)


def excerpt(folder):
    found = []
    for path in folder.glob('*.o'):
        obj = frames.Object(path.read_bytes())
        for names, sec, start, size in obj.functions():
            if 'driver' not in names:
                continue
            body = obj.section(sec)
            require(names == ['driver'] and start == 0 and size == len(body), 'complete driver STT_FUNC')
            rels, locations = [], {}
            for i, (kind, sym, addend) in sorted(obj.relocations(sec).items()):
                name = obj.symbol(sym)
                rels.append(dict(offset=i, width=4, kind=kind, addend=addend, symbol=name))
                if kind == 2:
                    _, _, ds, pos, _ = obj.syms[sym]
                    require(pos == 0 and len(obj.section(ds)) == 24, 'Location size')
                    ptr, n, line, col = struct.unpack('<QQII', obj.section(ds))
                    (at, (file_kind, f_sym, file_add)), = obj.relocations(ds).items()
                    _, _, fs, fpos, _ = obj.syms[f_sym]
                    begin = fpos + file_add
                    require((ptr, at, file_kind) == (0, 0, 1) and 0 <= begin <= len(obj.section(fs)) - n,
                            'Location pointer')
                    source = obj.section(fs)[begin:begin+n].decode()
                    if source.endswith('hashbrown-0.15.2/src/raw/mod.rs'):
                        source = 'hashbrown-0.15.2/src/raw/mod.rs'
                    require(source in (str(P / 'probe.rs'), 'hashbrown-0.15.2/src/raw/mod.rs'),
                            'unexpected compiler location path')
                    locations[name] = dict(path=source, line=line, column=col)
            found.append(dict(symbol='driver', source_hex=body.hex(), relocations=rels,
                              compiled_frame=frame_data(obj.frame(sec, 0)), compiled_locations=locations))
    item, = found
    return item


CRATE = Path('research/work-items/RE-010-node115-address-row-entry/probe')
VENDOR = Path('src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2')
BASE_RS = Path('src/node115-base/src/l1_map.rs')
SOURCES = [P/'probe.rs', P/'cases.rs', BASE_RS, CASES, CRATE/'Cargo.lock', CRATE/'Cargo.toml',
           VENDOR/'Cargo.toml', VENDOR/'src/table.rs', VENDOR/'src/raw/mod.rs']
CFG = {'central': [], 'timed': ['--cfg', 'upper'], 'recording': ['--cfg', 'upper', '--cfg', 'recording']}


def build(folder, test):
    deps = folder / 'deps'
    subprocess.run(['cargo', '+1.95.0', 'build', '--quiet', '--offline', '--locked', '--release',
                    '-j1', '--target', HOST, '--target-dir', deps, '--manifest-path', CRATE / 'Cargo.toml',
                    '-p', 'indexmap'], cwd=ROOT, check=True)
    libs = deps / HOST / 'release/deps'
    hb, = libs.glob('libhashbrown-*.rlib')
    flags = ['rustc', '+1.95.0', '--edition=2024', '--target', HOST, '--crate-name', 'trial',
             '-Copt-level=3', '-Coverflow-checks=yes']
    out = []
    for copy in COPIES:
        args = [*flags, *CFG[copy]]
        if copy != 'central':
            args.extend(['-L', f'dependency={libs}', '--extern', f'hashbrown={hb}'])
        if test:
            print('Rust tests for', copy, flush=True)
            runner = folder / ('cases-' + copy)
            subprocess.run([*args, '-Ccodegen-units=1', '--test', P / 'probe.rs', '-o', runner],
                           cwd=ROOT, check=True)
            subprocess.run([runner, '--test-threads=1'], check=True, cwd=ROOT)
        row = {}
        for control in (False, True):
            target = folder / (copy + ('-control' if control else ''))
            target.mkdir()
            option = 'late_day' if copy == 'central' else 'no_companion'
            cmd = [*args, '--crate-type=bin', '-Ccodegen-units=3', '--emit=obj', '--out-dir', target]
            if control:
                cmd += ['--cfg', option]
            subprocess.run([*cmd, P / 'probe.rs'], cwd=ROOT, check=True)
            compiled = excerpt(target)
            if not control:
                row = dict(copy=copy, **compiled)
            else:
                row['negative'] = dict(cfg=option, **compiled)
        out.append(row)
    return out


def rebuild():
    version = subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True)
    require('commit-hash: ' + REV in version and 'host: ' + HOST in version and
            'LLVM version: 22.1.2' in version, 'Linux rustc toolchain')
    print(version.rstrip(), flush=True)
    scratch = ROOT/'work/reassess'
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as first:
        records = build(Path(first), True)
    with tempfile.TemporaryDirectory(dir=scratch) as second:
        require(records == build(Path(second), False), 'two fresh builds diverged')
    print('Repeated all three positive and three negative builds in clean directories.', flush=True)
    return records


def place(code, rels, start, fields):
    require(len(fields) == len(rels), 'relocation count')
    out = bytearray(code)
    declared, symbols = {}, {}
    for r, (off, kind, fragment, va) in zip(rels, fields, strict=True):
        sym = r['symbol']
        require((r['offset'], r['width'], r['kind'], r['addend']) == (off, 4, kind, -4) and fragment in sym,
                f'relocation {off:#x}')
        require(declared.setdefault(sym, va) == va and symbols.setdefault(va, sym) == sym, 'ambiguous binding')
        require(code[off:off + 4] == bytes(4), 'nonzero addend field')
        struct.pack_into('<i', out, off, va + r['addend'] - (start + off))
    return bytes(out)


def compare_locations(row):
    result = []
    source = (HERE/'probe.rs').read_text().splitlines()
    for rel, (_, kind, _, va) in zip(row['relocations'], plan(row['copy']), strict=True):
        if kind != 2:
            continue
        val = row['compiled_locations'][rel['symbol']]
        expected, line, col = LOCATIONS[va]
        if expected.startswith('hashbrown'):
            require((val['path'], val['line'], val['column']) == (expected, line, col), 'hashbrown location')
            label = 'same vendor source suffix and coordinates'
        else:
            require(val['path'] == str(P / 'probe.rs'), 'probe location')
            text = source[val['line']-1]
            if va in (0x6487460, 0x6493948):
                require('Location::caller()' in text, 'source reporter')
                add, volume = [i+1 for i, s in enumerate(source)
                               if s.startswith('fn add(') or s.startswith('fn volume(')]
                require(add < val['line'] and (val['line'] < volume) == (va == 0x6487460), 'quantity type')
            elif va == 0x649e948:
                require('rows[i]' in text, 'source key bounds')
            elif va == 0x64b0f90:
                require('cells[index]' in text, 'source entry bounds')
            else:
                raise ValueError('unclassified Location')
            label = 'role only, source path and coordinates differ'
        result.append(dict(offset=rel['offset'], target=hex(va), relation=label))
    return result


def reject(f, message):
    try:
        f()
    except ValueError:
        return 1
    raise ValueError('accepted mutation ' + message)


def controls(copy, src, target, row):
    start = COPIES[copy][0]
    fields = plan(copy)
    rels = row['relocations']
    count = 0
    for change in [dict(offset=1), dict(width=5), dict(kind=2), dict(addend=-3), dict(symbol='wrong')]:
        bad = [dict(rels[0], **change), *rels[1:]]
        count += reject(lambda: place(src, bad, start, fields), 'field')
    displaced = 0
    for i, (off, kind, fragment, va) in enumerate(fields):
        bad_plan = [(o, t, n, v + 1 if v == va else v) for o, t, n, v in fields]
        bad = place(src, rels, start, bad_plan)
        require(bad != target and bad[off:off+4] != target[off:off+4] and
                compare(bad, target, rels)['relocation_qualified'], 'shifted target control')
        displaced += 1
    valid = place(src, rels, start, fields)
    for off in range(len(target)):
        for bit in range(8):
            changed = bytearray(target)
            changed[off] ^= 1 << bit
            require(changed != valid, 'one-bit error')
    unwind = row['compiled_frame']
    changed = json.loads(json.dumps(unwind, sort_keys=True))
    changed['sites'][1][2] += 1
    reject(lambda: match_unwind(changed, row['target_frame']), 'landing pad')
    changed = dict(unwind, lsda='00'+unwind['lsda'][2:])
    reject(lambda: match_unwind(changed, row['target_frame']), 'LSDA')
    alternative = row['negative']
    alt = bytes.fromhex(alternative['source_hex'])
    if copy == 'central':
        metrics = compare(alt, target, alternative['relocations'])
        require(not metrics['relocation_qualified'], 'deferred day load matched')
        negative = dict(comparison=metrics)
    else:
        require(len(alt) == 3068 and len(alternative['relocations']) == 41, 'no constructor control')
        negative = dict(reason='different STT_FUNC size', source_size=len(alt), target_size=len(target))
    return dict(rejected_field_edits=count, displaced_references=displaced, rejected_target_bits=len(target)*8,
                rejected_unwind_edits=2, negative_build=negative)


def measure(image, row, cursor):
    copy = row['copy']
    start, size, ins, *_ = COPIES[copy]
    require(row['symbol'] == 'driver', 'source symbol')
    refs = inspect_targets(image, copy)
    src = bytes.fromhex(row.pop('source_hex'))
    target = image.body(start, size)
    rels = row['relocations']
    metrics = compare(src, target, rels)
    require(metrics['relocation_qualified'] and metrics['raw_equal_bytes'] == (2481 if copy == 'central' else 2919),
            'unexpected comparison')
    placed = place(src, rels, start, plan(copy))
    require(placed == target, 'full placement ' + copy)
    frame = image.frame(start)
    native = frame_data(frame)
    match_unwind(row['compiled_frame'], native)
    require(len(frame['sites']) == (6 if copy == 'central' else 9), 'LSDA ranges')
    row.update(start=start, end=start+size, source_offset=cursor, instructions=ins, target_hex=target.hex(),
               target_body_sha256=digest(target), source_body_sha256=digest(src), placed_sha256=digest(placed),
               target_frame=native, fde=hex(frame['fde']), cie=hex(frame['cie_va']), lsda=hex(frame['lsda_va']),
               target_references=refs, comparison=metrics, location_bindings=compare_locations(row),
               wrapper=route(image, copy))
    row['controls'] = controls(copy, src, target, row)
    gap = (len(row['compiled_frame']['cfa'])-len(native['cfa']))//2
    print(f"{copy} {start:#x}..{start+size:#x}, {ins} instructions, {metrics['raw_equal_bytes']}/{size} raw,"
          f" {metrics['equal_non_relocation_bytes']}/{metrics['non_relocation_bytes']} outside {len(rels)} RELA,"
          f" {size}/{size} placed, {len(frame['sites'])} LSDA sites, {gap} extra CFA padding bytes.")
    print(f"  Rejected {size*8} target bit flips, 5 field mutations, {len(rels)} displaced references,"
          f" 2 unwind mutations and the {row['negative']['cfg']} build.")
    return src


def window(idx, row):
    length = row['end'] - row['start']
    records = str(P/'records.json')
    return dict(id=f"node115-i3924-action-dispatch-reassess-{row['start']:x}",
                label=f"Action dispatch {row['copy']} reassess_fees ({row['start']:#x})",
                target='node115', component='action-dispatch', start=row['start'], end=row['end'],
                target_body_sha256=row['target_body_sha256'], evidence=records,
                source_kind='first-party clean-room rebuild',
                boundary_basis='Complete #115 FDE and rustc 1.95.0 driver STT_FUNC with CIE, CFA and LSDA checks',
                source=dict(path=str(P/'rebuilt.hex'), encoding='hex', offset=row['source_offset'], length=length,
                            body_sha256=row['source_body_sha256']),
                relocations=dict(path=records, pointer=['records', idx, 'relocations']))


def recorded():
    inputs = loads_evidence((HERE/'records.json').read_bytes())['records']
    source = bytes.fromhex((HERE/'rebuilt.hex').read_text())
    rows = []
    for r in inputs:
        row = {k: r[k] for k in ('copy', 'symbol', 'relocations', 'compiled_frame', 'compiled_locations', 'negative')}
        i, n = r['source_offset'], r['end'] - r['start']
        rows.append(dict(row, source_hex=source[i:i+n].hex()))
    return rows


def verify(image, rows, write):
    require([r['copy'] for r in rows] == list(COPIES), 'build order')
    data = bytearray()
    for row in rows:
        data.extend(measure(image, row, len(data)))
    source = {str(f): digest((ROOT/f).read_bytes()) for f in SOURCES}
    require(source[str(CASES)] == FIXTURES, 'interpreted fixture set')
    proof = dict(target_sha256=SHA, rustc=REV, inputs=source, bindings=bindings(image), records=rows)
    shard = dict(schema_version=1, windows=[window(i, row) for i, row in enumerate(rows)])
    for path, text in [(HERE/'rebuilt.hex', data.hex()+'\n'), (HERE/'records.json', json.dumps(proof, indent=1, sort_keys=True)+'\n'),
                       (SHARD, json.dumps(shard, separators=(',', ':'), sort_keys=True)+'\n')]:
        if write:
            path.write_text(text)
        require(text.encode() == path.read_bytes(), 'changed proof ' + path.name)
        print(path.name, digest(text.encode()))


if __name__ == '__main__':
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument('--rebuild', action='store_true', help='run tests and two fresh Linux builds')
    arg.add_argument('--write', action='store_true', help='regenerate evidence and shard after rebuilding')
    options = arg.parse_args()
    image = frames.load_target()
    require(digest(image.data) == SHA, 'node #115')
    print(P, SHA, platform.system(), platform.machine(), 'Python', platform.python_version(),
          'Capstone', capstone.__version__, flush=True)
    verify(image, rebuild() if options.rebuild or options.write else recorded(), options.write)
