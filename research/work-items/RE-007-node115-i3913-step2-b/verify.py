#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-007 #3913. Static comparison of builder ownership in the perpetual quote."""
from dataclasses import asdict, replace
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/i3913-step2-b'
BASE = 'ad57256cb8bdb283786f717dc0d89eaaab1ae9a2'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
Q, END, PAD = 0x3c15ba0, 0x3c16675, 0x3c16640
OLD = HERE.parent / 'RE-004-fees-perp-quote'
RES = HERE.parent / 'RE-004-i3913-quote-residual-paths'
sys.path.insert(0, str(ROOT / 'tools'))
import risk_position_update115 as cpu
import foundation_lsda_call_site as lsda
import fees_credit_distribution_115 as target

if not __debug__:
    raise SystemExit("Assertions required")


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


prior = load('quote_residual_3913b', RES / 'verify.py')
old = load('quote_census_3913b', OLD / 'census.py')
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def instructions(data, va):
    rows = list(md.disasm(data, va))
    assert sum(i.size for i in rows) == len(data)
    starts = {i.address for i in rows}
    assert all(i.operands[0].imm in starts for i in rows if i.group(cs.CS_GRP_JUMP))
    return rows


def sites(table, data):
    rows = lsda.decode_lsda(table, 0, 0)['call_sites']
    starts = {i.address for i in instructions(data, 0)}
    assert table[:3] == bytes.fromhex('ffff01')
    for row in rows:
        start = row['start_offset']
        end = start + row['byte_length']
        assert start in starts and (end in starts or end == len(data))
        assert row['action'] == 0 and int(row['landing_pad'], 16) in starts
    return rows


def landing(rows, ret):
    # Itanium unwinding looks up the instruction before the return PC.
    found = [int(r['landing_pad'], 16) for r in rows
             if r['start_offset'] <= ret - 1 < r['start_offset'] + r['byte_length']]
    assert len(found) <= 1
    return found[0] if found else 0


def call_map(data, rows):
    calls = {}
    for i in instructions(data, Q):
        if i.mnemonic != 'call':
            continue
        dest = i.operands[0].imm if i.bytes[0] == 0xe8 else i.address + i.size + i.disp
        pad = landing(rows, i.address + i.size - Q)
        calls[i.address] = (dest, Q + pad if pad else 0)
    return calls


def protected(calls):
    # Associate by destination, including which lookup/report has a pad.
    tags = {0x64e9638: 'builder', 0x4716f00: 'lookup', 0x64e9640: 'referral',
            0x64e4ea8: 'split'}
    out = {tags[d]: (pc, pad) for pc, (d, pad) in calls.items() if pad}
    assert len(out) == sum(bool(pad) for d, pad in calls.values()) == 4
    assert set(out) == set(tags.values())
    assert out['lookup'][0] == max(pc for pc, (d, _) in calls.items() if d == 0x4716f00)
    return out


def capture(image):
    img = target.Image(image.blob)
    frames = target.Fdes(img)
    frame = frames.range_of(Q)
    assert frame['fde'] == 0x124341c and frame['end'] == END
    xrefs = old.trace(img, frames)
    assert xrefs['sites'] == [0x4485d69, 0x4488080]
    raw = img.read(Q, END-Q)
    assert len(instructions(raw, Q)) == 593
    fde = img.read(frame['fde'], 84)
    at = frame['fde'] + 17 + struct.unpack_from('<i', fde, 17)[0]
    assert fde[16] == 4 and at == 0x2f7ad0
    table = img.read(at, 40)
    rows = sites(table, raw)
    calls = call_map(raw, rows)
    assert {hex(pc): d for pc, (d, _) in calls.items()} == xrefs['calls']
    assert protected(calls) == dict(builder=(0x3c160c5, PAD+2), lookup=(0x3c162df, PAD+2),
                                    referral=(0x3c16362, PAD+2), split=(0x3c165a3, PAD))
    assert calls[0x3c165df] == (0x64e4ea8, 0)
    return dict(frame=frame, file_offset=image.offset(Q), sha256=sha(raw), raw=raw.hex(),
                fde=fde.hex(), table=table.hex(), lsda_va=at, sites=rows, calls=calls, xrefs=xrefs)


# Object calls bind to observed roles. These three slots exist only in the
# test address space. No Rust allocator shim is mapped to a target call.
SHIM, RALLOC, RFREE = 0x7000000, 0x7000008, 0x7000010
CALLS = {'6lookup17h': 0x4716f00, '15active_discount17h': 0x64e6da8,
         '20incremental_discount17h': 0x64e9638, '17referrer_fraction17h': 0x64e9640,
         '15report_overflow17h': 0x64e4ea8, '12handle_error': prior.HANDLE_ERROR,
         '13unwrap_failed': prior.UNWRAP, '_rjem_je_malloc': prior.ALLOC,
         '_rjem_je_sdallocx': prior.RELEASE, 'memcpy': prior.MEMCPY,
         '_Unwind_Resume': 0x63f0a50, '__rust_no_alloc_shim': SHIM,
         '___rust_alloc': RALLOC, '___rust_dealloc': RFREE}


def build_record(path, elf, func, source):
    sym = elf.get_section_by_name('.symtab').get_symbol
    sec = elf.get_section(func['st_shndx'])
    raw = sec.data()
    assert elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64'
    assert sec.name == '.text.' + func.name and func['st_value'] == 0
    assert len(raw) == func['st_size']
    rows = instructions(raw, 0)
    operands = {i.address+i.size-4: i for i in rows if i.mnemonic == 'call' or 'rip' in i.op_str}
    frame = elf.get_section_by_name('.eh_frame').data()
    frels = list(elf.get_section_by_name('.rela.eh_frame').iter_relocations())
    rel, = [r for r in frels if sym(r['r_info_sym'])['st_shndx'] == func['st_shndx']]
    off = rel['r_offset'] - 8
    fde = frame[off:off+4+struct.unpack_from('<I', frame, off)[0]]
    assert int.from_bytes(fde[12:16], 'little') == len(raw) and fde[16] == 4
    links = []
    for r in frels:
        if off <= r['r_offset'] < off+len(fde):
            section = elf.get_section(sym(r['r_info_sym'])['st_shndx'])
            links.append([r['r_offset']-off, r['r_info_type'], r['r_addend'], section.name])
    assert links == [[8, 2, 0, sec.name], [17, 2, 0, '.gcc_except_table.' + func.name]]
    table = elf.get_section_by_name(links[1][-1]).data()
    entries = sites(table, raw)
    placed = bytearray(raw)
    fields, static = [], {}
    for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
        pos, kind, add = r['r_offset'], r['r_info_type'], r['r_addend']
        s = sym(r['r_info_sym'])
        name = s.name or elf.get_section(s['st_shndx']).name
        ins = operands.pop(pos)
        assert add == -4 and raw[pos:pos+4] == bytes(4)
        if ins.mnemonic == 'call':
            dest, = [addr for marker, addr in CALLS.items() if marker in name]
            assert kind == (4 if dest in (0x4716f00, 0x63f0a50) else 9)
            assert ins.bytes[0] == (0xe8 if kind == 4 else 0xff)
        else:
            assert kind == 2 and ins.disp_offset == pos-ins.address and ins.size-ins.disp_offset == 4
            section = elf.get_section(s['st_shndx'])
            width = section['sh_entsize'] if name.startswith('.LCPI') else section['sh_size']
            value = section.data()[s['st_value']:s['st_value']+width]
            assert len(value) == width
            # Keep compiler-local constants and diagnostics separate from target data.
            dest = 0x7100000 + 64*r['r_info_sym']
            if name.startswith('.LCPI'):
                assert width in (8, 16)
            elif len(value) == 24:
                _, length, line, col = struct.unpack('<QQII', value)
                assert length == len('perp-quote/quote.rs')
                statement = source[line-1][col-1:]
                assert statement.startswith(('report_overflow(0)', 'unwrap()')), (statement,line,col)
            elif len(value) == 43:
                assert value == b"called `Result::unwrap()` on an `Err` value"
            else:
                assert len(value) == 32 and ins.op_str.startswith('rcx,')
            static[dest] = value.hex()
        fields.append([pos, kind, add, r['r_info_sym'], name, dest])
        struct.pack_into('<i', placed, pos, dest+add-(Q+pos))
    assert not operands
    decoded = instructions(bytes(placed), Q)
    for ins, field in zip([i for i in decoded if i.mnemonic == 'call' or 'rip' in i.op_str],
                          fields, strict=True):
        assert ins.address+ins.size-4 == Q+field[0]
        dest = ins.operands[0].imm if ins.bytes[0] == 0xe8 else ins.address+ins.size+ins.disp
        assert dest == field[-1]
    return dict(object=path.name, object_sha256=sha(path.read_bytes()), symbol=func.name,
                raw=raw.hex(), sha256=sha(raw), size=len(raw), instruction_count=len(rows),
                fields=fields, placed=placed.hex(), constants=static, fde=fde.hex(),
                fde_offset=off, frame_links=links, table=table.hex(), sites=entries,
                calls=call_map(bytes(placed), entries))


def extract(d):
    result = []
    source = (d/'quote.rs').read_text().splitlines()
    for path in sorted(d.glob('*.rcgu.o')):
        with path.open('rb') as f:
            elf = ELFFile(f)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size'] and old.SYMBOLS[Q] in sym.name:
                    result.append(build_record(path, elf, sym, source))
    row, = result
    return row


EXCEPTION = 0x1234abcd00009999


class Resumed(Exception):
    pass


def run(image, record, case, inject=None, changes=None, seen=None, spare=False):
    """Interpret the entire quote up to a selected call. Supply the unwinder's
    landing context there and follow actual cleanup instructions to Resume."""
    events, tail = [], []
    mach = prior.new_machine(image, changes)
    code = bytes.fromhex(record.get('placed', record['raw']))
    if 'placed' in record:
        read = mach.read_code

        def object_code(va, n):
            if Q <= va < Q+len(code):
                return code[va-Q:va-Q+n]
            return read(va, n)

        mach.read_code = object_code
        for addr, value in record['constants'].items():
            mach.memory.statics[addr] = int.from_bytes(bytes.fromhex(value), 'little')
        for addr in [SHIM, RALLOC, RFREE]:
            mach.memory.statics[addr] = addr
        mach.slots[SHIM] = lambda m: None

    def release(m):
        events.append(('release', m.regs[cpu.RDI], m.regs[cpu.RSI], m.regs[cpu.RDX]))
        m.regs[cpu.RAX] = cpu.POISON

    def resume(m):
        events.append(('resume', m.regs[cpu.RDI]))
        raise Resumed

    mach.calls[0x63f0a50] = resume
    mach.slots[RFREE] = release
    old_step = mach.step
    calls = record['calls']
    fault = protected(calls).get(inject)
    if inject == 'debit':
        fault, = [(pc, pad) for pc, (d, pad) in calls.items() if d == 0x64e4ea8 and not pad]
    entered = False

    def step(row):
        nonlocal entered
        if row.va == Q and spare and case.present:
            # A full 512-byte arena, including the zero-length case.
            mach.memory.put_bytes(prior.BUILDER, struct.pack('<QQ', 16, prior.SHARES))
        if entered:
            tail.append(row.va)
        if fault and row.va == fault[0]:
            assert row.op in ('call', 'calli')
            pad = landing(record['sites'], row.next-Q)
            events.append(('raise', inject))
            if not pad:
                events.append(('propagate', EXCEPTION))
                raise Resumed
            assert Q+pad == fault[1]
            entered = True
            mach.slots[prior.FAKE[prior.RELEASE]] = release
            for reg in cpu.VOLATILE:
                mach.regs[reg] = cpu.POISON
            mach.regs[cpu.RAX], mach.regs[cpu.RDX] = EXCEPTION, 0
            return Q+pad
        if row.va in calls and calls[row.va][0] == RALLOC:
            assert mach.regs[cpu.RSI] == 8
            mach.slots[RALLOC] = mach.slots[prior.FAKE[prior.ALLOC]]
        return old_step(row)

    mach.step = step
    try:
        outcome = prior.reference(mach, case, events)
        assert not inject, (inject, outcome, events)
    except Resumed:
        assert inject
        outcome = ('unwind', inject)
    if seen is not None:
        seen.update(mach.seen)
    if spare and case.present:
        assert mach.memory.read(prior.BUILDER, 8) == 16
        assert mach.memory.read(prior.BUILDER+8, 8) == prior.SHARES
        assert mach.memory.read(prior.BUILDER+16, 8) == case.shares
    if case.shares:
        original = b''.join(struct.pack('<Q20s4s', 1000+i, bytes([0x20+i])*20, b'\\'*4)
                            for i in range(case.shares))
        assert mach.memory.bytes_at(prior.SHARES, len(original)) == original
        if any(e[0] == 'copy' for e in events):
            assert mach.memory.bytes_at(prior.ARENA, len(original)) == original
    return dict(outcome=outcome, events=events, tail=tail)


def faults():
    for name in ['builder', 'lookup', 'referral', 'split']:
        for n in [-1, 0, 1, 3, 16]:
            if n < 0 and name == 'builder':
                continue
            case = prior.Fixture(present=int(n >= 0), shares=max(0, n), fee=10,
                                 builder_level=0. if name != 'builder' else 1.)
            if name == 'split':
                case = replace(case, custom=1, ref=0, scale=-0.5, x=10.,
                               notional=9_000_000_000_000_000_000)
            yield name, case
    yield 'debit', prior.Fixture(present=1, shares=3, fee=prior.MAX, x=10., tx=100.,
                                 notional=9_000_000_000_000_000_000)


def check_pad(t, a):
    before = min(pad for _, pad in protected(a['calls']).values())
    assert before-Q == 0xa90
    assert protected(a['calls'])['split'][1] == before
    assert all(pad == before+2 for key, (_, pad) in protected(a['calls']).items() if key != 'split')
    raw = bytes.fromhex(a['raw'])[before-Q:]
    ref = bytes.fromhex(t['raw'])[PAD-Q:]
    assert len(raw) == len(ref) == 53
    fields = [(pos-(before-Q), k, add, name, dest) for pos,k,add,_,name,dest in a['fields']
              if pos >= before-Q]
    assert fields == [(41, 9, -4, '_rjem_je_sdallocx', 0x64df4a0),
                      (49, 4, -4, '_Unwind_Resume', 0x63f0a50)]
    placed = bytearray(raw)
    for pos, _, add, _, dest in fields:
        assert placed[pos:pos+4] == bytes(4)
        struct.pack_into('<i', placed, pos, dest+add-(PAD+pos))
    def diff(b):
        return [[n, x, y] for n, (x,y) in enumerate(zip(b,ref,strict=True)) if x != y]
    assert diff(placed) == [[9, 0x40, 0x58], [27, 0x40, 0x58]]
    seq = list(md.disasm(placed, PAD))
    assert len(seq) == 13
    return dict(target_start=PAD, source_offset=before-Q, raw=raw.hex(), placed=placed.hex(),
                target=ref.hex(), fields=fields, raw_diff=diff(raw), placed_diff=diff(placed),
                disassembly=[[i.address, i.bytes.hex(), i.mnemonic, i.op_str] for i in seq])


def unwinds(image, builds):
    traces = []
    for name, case in faults():
        group = {kind: run(image, rec, case, name, spare=True) for kind, rec in builds.items()}
        n = 32*case.shares if name != 'debit' else 0
        expected = ([('alloc', n), ('copy', n)] if n else []) + [('raise', name)]
        if n:
            expected.append(('release', prior.ARENA, n, 0))
        expected.append(('propagate' if name == 'debit' else 'resume', EXCEPTION))
        assert group['target']['events'] == group['after']['events'] == expected
        assert group['adapter']['events'] == expected
        # The original Rust deallocation boundary used alignment as argument 3.
        assert group['before']['events'] == [(*e[:3], 8) if e[0] == 'release' else e for e in expected]
        for kind in ('target', 'after'):
            tail = group[kind]['tail']
            first = min(pad for _, pad in protected(builds[kind]['calls']).values())
            offset = [pc-first for pc in tail]
            if kind == 'target':
                reference = offset
            else:
                assert offset == reference
        traces.append(dict(site=name, case=asdict(case), input_capacity=16 if case.present else None,
                           traces=group))
    assert len(traces) == 20
    return traces


def lengths(image, builds):
    records = []
    for count in [1, 16, (1<<58)-1, 1<<58, (1<<59)-1, 1<<59, (1<<59)+1, prior.MAX]:
        c = prior.Fixture(present=1, shares=1, fee=10, forged_len=count, alloc_fail=1)
        group = {key: run(image, rec, c) for key, rec in builds.items()}
        size = count*32 & prior.MAX
        fits = int(count*32 <= (1<<63)-8)
        assert group['target'] == group['adapter'] == group['after']
        assert group['target']['outcome'] == ('stop', 'handle_error', 8*fits, size, fits)
        assert group['before']['outcome'] == ('stop', 'handle_error', 8, size, 1)
        records.append(dict(length=count, traces=group))
    assert sum(r['traces']['before'] != r['traces']['target'] for r in records) == 5
    return records


def ordinary(image, builds, seen):
    # Check the old corpus directly, then replay the injected calls' ordinary
    # (no exception) twins with spare input capacity through both versions.
    known = prior.cases()
    assert len(known) == 41
    lines, pairs = [], []
    from dataclasses import astuple
    for idx, c in enumerate(known + list(dict.fromkeys(c for _, c in faults()))):
        spare = idx >= len(known)
        if idx == len(known):
            assert len({pc for pc in seen if Q <= pc < END}) == 579
        tr = run(image, builds['target'], c, seen=seen, spare=spare)
        obj = run(image, builds['after'], c, spare=spare)
        lines.append('\t'.join(map(str, (*astuple(c), *tr['outcome']))) + '\n')
        lhs, rhs = tr['outcome'], obj['outcome']
        constants = builds['after']['constants']
        if lhs[:2] == ('stop','unwrap_failed'):
            assert lhs == ('stop','unwrap_failed',0x7bc44d,43,0)
            assert rhs[:2] == lhs[:2] and rhs[3:] == lhs[3:]
            assert bytes.fromhex(constants[rhs[2]]) == b"called `Result::unwrap()` on an `Err` value"
        elif lhs[0] == 'stop':
            assert lhs == rhs
        else:
            assert lhs[:-1] == rhs[:-1]
            assert not c.present or lhs[-2] == 1
        for left, right in zip(tr['events'], obj['events'], strict=True):
            if left[0] == 'report':
                assert right[:2] == left[:2] == ('report',0)
                line = struct.unpack_from('<I', bytes.fromhex(constants[right[2]]), 16)[0]
                assert {165:0x64765d0, 210:0x64935f8}[line] == left[2]
            else:
                assert left == right
        pairs.append(dict(target=tr, after=obj))
    assert ''.join(lines[:41]).encode() == (RES/'residual.tsv').read_bytes()
    (WORK/'normal.tsv').write_text(''.join(lines))
    assert len(pairs) == 56
    return pairs


def controls(image, t, a):
    # Semantic mutations are independent of the byte diff in check_pad.
    c = next(c for name,c in faults() if name == 'split' and c.shares == 3)
    out = []
    for kind, rec in [('target', t), ('after', a)]:
        pad = protected(rec['calls'])['split'][1]
        clean = run(image, rec, c, 'split', spare=True)
        for at, was, now in [(21,0x74,0x75), (31,5,4), (36,0x70,0x40),
                             (47,0xdf,0xc7)]:
            # JE->JNE, half stride, wrong pointer, RAX instead of saved RBX.
            code = bytearray.fromhex(rec.get('placed', rec['raw']))
            assert code[pad-Q+at] == was, (at, code[pad-Q+at])
            code[pad-Q+at] = now
            if kind == 'target':
                bad = run(image, rec, c, 'split', {pad+at:now}, spare=True)
            else:
                bad = run(image, dict(rec, placed=code.hex()), c, 'split', spare=True)
            assert bad['events'] != clean['events']
            out.append(dict(arm=kind, address=pad+at, original=was, mutation=now, trace=bad))
    return out


def metadata_controls(t, a):
    # Reject a PC-relative field with the wrong addend, kind, offset or
    # destination. Validate the split-report cleanup PC independently.
    rejected = []
    for pos in (0xab9, 0xac1):
        for col in (0, 1, 2, 5):
            fields = [list(field) for field in a['fields']]
            item, = [field for field in fields if field[0] == pos]
            item[col] ^= 1
            try:
                check_pad(t, dict(a, fields=fields))
            except AssertionError:
                rejected.append([pos, col])
            else:
                raise AssertionError('altered RELA field accepted')
    table = bytearray.fromhex(a['table'])
    # The other pad is a valid instruction boundary but loses the jump.
    at = table.index(bytes.fromhex('901500'))
    table[at] ^= 2
    entries = sites(bytes(table), bytes.fromhex(a['raw']))
    merged = call_map(bytes.fromhex(a['placed']), entries)
    assert len({p for _, p in protected(merged).values()}) == 1
    try:
        check_pad(t, dict(a, calls=merged))
    except AssertionError:
        return dict(rejected_fields=rejected, merged_lsda=table.hex(), offset=at)
    raise AssertionError('merged cleanup entries accepted')


def inputs():
    files = [OLD/name for name in ['quote.rs','checks.rs','census.py','census.json','bodies.bin']]
    files += [RES/'verify.py', RES/'residual.tsv', HERE/'settle.rs', HERE/'build.sh', HERE/'behavior.rs']
    files += [ROOT/'src/node115-fees/src'/name for name in
              ('stake_delta.rs','referral_volume.rs','volume_fold.rs')]
    files += [HERE.parent/dir/name for dir in ['RE-004-node115-set-referrer','RE-002-node115-rayon-bridge-jobs']
              for name in ['Cargo.toml','Cargo.lock']]
    files += [HERE.parent/'RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs',
              HERE.parent/'RE-002-node115-rayon-bridge-jobs/jem/Cargo.toml',
              HERE.parent/'RE-004-fees-rate-tuple/census.py']
    files += [prior.PRIOR/name for name in ('quotes.py','quotes.tsv','builder_quotes.py')]
    files += [ROOT/'tools'/name for name in ('risk_position_update115.py','foundation_lsda_call_site.py',
              'fees_credit_distribution_115.py','elf_index.py','fde_extents.py')]
    files += [WORK/'a'/kind/name for kind in ('before','adapter','after')
              for name in ('discounts.rs','volume_fold.rs','referral_volume.rs','quote.rs')]
    return {str(f.relative_to(ROOT)):sha(f.read_bytes()) for f in files}


def portable(data, archived):
    # Keep both raw reports. Check the object hashes against their build
    # evidence before comparing the extracted records across directories.
    names = set()
    for kind in ('before', 'adapter', 'after'):
        row = data['builds'][kind]
        digest = row.pop('object_sha256')
        for run in 'ab':
            obj = WORK/run/kind/row['object']
            if archived:
                line = f'{digest}  {obj.relative_to(ROOT)}'
                assert line in (HERE/'validation.log').read_text().splitlines()
            else:
                assert sha(obj.read_bytes()) == digest
        for field in row['fields']:
            if re.fullmatch(r'\.text\._ZN10fees_quote6lookup17h[a-f0-9]{16}E', field[4]):
                names.add(field[4])
                field[4] = '.text._ZN10fees_quote6lookup17h<hash>E'
    assert len(names) == 1
    return data


def main():
    print('RE-007-node115-i3913-step2-b #3913', BASE, 'node #115', SHA)
    image = cpu.load_image(expected=SHA)
    prior.authenticate(image)
    t = capture(image)
    builds = {'target': t}
    for kind in ['before', 'adapter', 'after']:
        a, b = [extract(WORK/d/kind) for d in 'ab']
        assert a == b
        builds[kind] = a
        print(kind, a['size'], 'bytes', a['sha256'], len(a['fields']), 'RELA, object pair equal')
    a, b, adapter = builds['after'], builds['before'], builds['adapter']
    assert adapter['size'] == 2735
    assert len({pad for _, pad in protected(adapter['calls']).values()}) == 1
    for kind, record in builds.items():
        assert sum(dest == prior.HANDLE_ERROR for dest, _ in record['calls'].values()) == (1 if kind == 'before' else 2)

    previous = json.loads((OLD/'census.json').read_text())['records'][0]
    assert previous['start'] == Q and previous['end'] == END
    assert previous['target_body_sha256'] == t['sha256']
    assert previous['source_body_sha256'] == b['sha256']
    assert bytes.fromhex(b['raw']) == (OLD/'bodies.bin').read_bytes()[:b['size']]
    assert len({p for _,p in protected(b['calls']).values()}) == 1
    assert len({p for _,p in protected(a['calls']).values()}) == 2
    assert b['size'] == a['size'] == 2757 != END-Q
    pad = check_pad(t,a)
    print('cleanup', 53-len(pad['raw_diff']), 'raw and', 53-len(pad['placed_diff']),
          'placed of 53. Placed offsets, object and target:', pad['placed_diff'])
    print('Full extents unmatched, no aligned comparison or new window.')
    seen = prior.prior_coverage(image)
    body = {i.address for i in instructions(bytes.fromhex(t['raw']), Q)}
    assert len(seen & body) == 508
    normal = ordinary(image, builds, seen)
    missing = {pc for pc in body if pc >= PAD}
    assert body - seen == missing | {0x3c15f86}
    prior.finite_builder_product(image)
    traces = unwinds(image, builds)
    reached = {pc for row in traces for pc in row['traces']['target']['tail']}
    assert reached == missing and len(reached) == 13
    print('56 ordinary pairs (41 published + 15 distinct twins), 19 synthetic cleanups, 1 pre-clone propagation')
    print('579/593 ordinary union + 13 cleanup instructions = 592/593 with synthetic unwind only')
    limits = lengths(image, builds)
    print('Null allocator and length boundaries: before 3/8, adapter 8/8, after 8/8')
    rejected = controls(image, t, a)
    print(len(rejected), 'semantic code mutations detected')
    failures = metadata_controls(t, a)
    print('Rejected 8 relocation corruptions and merged LSDA entries')
    report = dict(metadata_controls=failures, base=BASE, node115=SHA, inputs=inputs(), builds=builds, pad=pad, unwinds=traces,
                  ordinary=normal, lengths=limits, controls=rejected, cleanup_visited=sorted(reached))
    (WORK/'records.json').write_text(json.dumps(report, indent=1, sort_keys=True)+'\n')
    actual = json.loads((WORK/'records.json').read_bytes())
    archived = json.loads((HERE/'records.json').read_bytes(), object_pairs_hook=_strict_object_pairs_216_2234)
    assert portable(actual, False) == portable(archived, True)
    print('Archived records reproduced modulo object hashes and lookup label suffix')


if __name__ == '__main__':
    main()
