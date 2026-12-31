#!/usr/bin/env python3
"""RE-010 #3924. Check the three #115 create_sub_account handler copies offline."""

import argparse
import csv
import json
import platform
import re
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
SHARD = ROOT / 'research/byte-windows/action-dispatch-ad23-subaccount.json'
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as frames
from byte_progress import compare, digest, loads_evidence, require
import cases

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
REV = '59807616e1fa2540724bfbac14d7976d7e4a3860'
HOST = 'x86_64-unknown-linux-gnu'
# handler entry, FDE range, instruction count, wrapper entry and call site
COPIES = {
    'central': (0x285c7e0, 2491, 466, 0x2c182b0, 0x2c185b7),
    'timed': (0x5342e30, 2246, 413, 0x5504260, 0x5504877),
    'recording': (0x5343700, 2621, 467, 0x551eda0, 0x551f3b7),
}
RELATIVE = {
    0x64e6a40: 0x366aca0, 0x64e6a48: 0x366a620, 0x64e6a50: 0x3c18260,
    0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df498: 0x141e264,
    0x64e4ea8: 0x4524e40, 0x64e0990: 0x1629690, 0x6443cd8: 0x43df4b,
}
# Role -> address. Values are the independently checked placement destinations,
# not bytes extracted from the target displacement.
EXTERNAL = {
    'derive_key': 0x64e6a40, 'append': 0x64e6a48, 'get_policy': 0x64e6a50,
    '_rjem_malloc': 0x64df480, '_rjem_sdallocx': 0x64df4a0,
    'memcpy': 0x64df508, 'handle_error': 0x64df498,
}


def plan(copy):
    direct = {'children': 0x4716880, 'context': 0x421dc00, '_Unwind_Resume': 0x63f0a50}
    got = EXTERNAL.copy()
    data = {}
    if copy == 'central':
        direct.update(volumes=0x2a8ae60, hash=0x2b6e540, find_user=0x26fe6d0, find_policy=0x26fe590,
                      settings=0x26f6360, profile=0x26f6bd0, holding_key_h=0x26f8030, holdings=0x26f7480)
        data['location'] = 0x6443cd8
        got['overflow'] = 0x64e4ea8
    else:
        direct.update(hash=0x4ef4560, find_user=0x4eff000, find_policy=0x4eff140, settings=0x582bfc0,
                      profile=0x582c250, holding_key=0x4ef4a80, holdings=0x582c1a0)
        if copy == 'recording':
            direct.update(sum=0x5ab80d0, record=0x51ca4e0)
            got['now'] = 0x64e0990
        else:
            direct['sum'] = 0x5ab7f60
    return {role: (k, dest) for k, table in [(4, direct), (9, got), (2, data)] for role, dest in table.items()}


def decode(data, start):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    rows = list(cs.disasm(data, start))
    require(sum(row.size for row in rows) == len(data), 'partial decode')
    return rows


def fields(rows, start):
    by_pc = {i.address: i for i in rows}
    for row in rows:
        nxt = row.address + row.size
        if row.group(capstone.CS_GRP_JUMP):
            op = row.operands[0]
            require(op.type == x86.X86_OP_IMM and op.imm in by_pc, 'branch boundary')
        if row.mnemonic == 'call' and row.operands[0].type == x86.X86_OP_IMM:
            require(row.imm_size == 4 and row.imm_offset == 1, 'call encoding')
            yield nxt - start - 4, 4, row.operands[0].imm
        else:
            rip = [o.mem.disp for o in row.operands if o.type == x86.X86_OP_MEM and o.mem.base == x86.X86_REG_RIP]
            if rip:
                require(row.mnemonic in ('call', 'lea') and len(rip) == 1 and row.disp_size == 4 and
                        row.disp_offset == row.size - 4, 'unexpected RIP address')
                yield nxt - start - 4, (9 if row.mnemonic == 'call' else 2), nxt + rip[0]
            else:
                require(row.mnemonic != 'call', 'unexpected indirect call')


def target(image, copy):
    start, size, count, wrapper, address = COPIES[copy]
    catalog = ROOT / 'research/work-items/RE-010-node115-action-entry-inventory/entries.tsv'
    with catalog.open() as src:
        row, = [r for r in csv.DictReader(src, delimiter='\t') if r['copy'] == copy and r['index'] == '6']
    require(row['variant'] == 'create_sub_account' and row['relation'] == 'calls' and
            (int(row['handler_va'], 0), int(row['handler_bytes']), int(row['wrapper_va'], 0)) ==
            (start, size, wrapper), 'entry inventory')
    wsize = image.fdes[wrapper]['end'] - wrapper
    require(wsize == int(row['wrapper_bytes']), 'wrapper FDE')
    ws = decode(image.body(wrapper, wsize), wrapper)
    calls = [i for i in ws if i.mnemonic == 'call' and i.operands[0].type == x86.X86_OP_IMM and i.operands[0].imm == start]
    require([i.address for i in calls] == [address], 'wrapper does not call handler')
    require(start + size == image.fdes[start]['end'], 'handler FDE')
    raw = image.body(start, size)
    rows = decode(raw, start)
    require(len(rows) == count, 'handler instruction count')
    by_tuple = {pair: role for role, pair in plan(copy).items()}
    placed = [(by_tuple[k, d], k, d) for _, k, d in fields(rows, start)]
    require(set(placed) == {(r, k, d) for r, (k, d) in plan(copy).items()}, 'incomplete plan')
    links = [dict(offset=o, role=by_tuple[k, d], kind=k, address=d) for o, k, d in fields(rows, start)]
    routes = dict(wrapper=wrapper, wrapper_bytes=wsize, call=address, call_hex=calls[0].bytes.hex())
    return raw, rows, placed, links, routes


def binding_evidence(image):
    dyn = list(image._symtab('.dynsym', '.dynstr'))
    imported = {0x64df508: ('.rela.dyn', 6, 'memcpy'), 0x64ee178: ('.rela.plt', 7, '_Unwind_Resume')}
    seen = {}
    for name in ['.rela.dyn', '.rela.plt']:
        sec = image.secs[name]
        data = image.data[sec['offset']:sec['offset'] + sec['size']]
        for slot, info, add in struct.iter_unpack('<QQq', data):
            if slot not in RELATIVE and slot not in imported:
                continue
            require(slot not in seen, 'duplicate dynamic relocation')
            kind, symbol = info & 0xffffffff, dyn[info >> 32][0]
            if slot in RELATIVE:
                require((name, info, add) == ('.rela.dyn', 8, RELATIVE[slot]), 'relative slot')
                require(slot == 0x6443cd8 or add in image.fdes, 'GOT callee FDE')
            else:
                require((name, kind, symbol) == imported[slot] and add == 0, 'dynamic symbol')
            seen[slot] = dict(slot=slot, table=name, kind=kind, symbol=symbol, addend=add)
    require(set(seen) == set(RELATIVE) | set(imported), 'missing dynamic relocation')
    off = image._offset('.plt', 0x63f0a50)
    jump = image.data[off:off + 6]
    require(jump[:2] == b'\xff\x25' and 0x63f0a56 + struct.unpack_from('<i', jump, 2)[0] == 0x64ee178, 'unwind PLT')
    starts = {d for c in COPIES for k, d in plan(c).values() if k == 4 and d != 0x63f0a50}
    starts.update(v for k, v in RELATIVE.items() if k != 0x6443cd8)
    callees = [dict(entry=d, end=image.fdes[d]['end']) for d in sorted(starts)]
    size, line, column = struct.unpack_from('<QII', image.data, image._offset('.data.rel.ro', 0x6443cd8) + 8)
    at = image._offset('.rodata', 0x43df4b)
    path = image.data[at:at + size]
    require(path.endswith(b'l1/src/qtys/impl_ntl.rs') and (line, column) == (682, 1), 'overflow Location')
    return dict(dynamic=list(seen.values()), callees=callees, resume_plt_hex=jump.hex(),
                overflow_location=dict(path_suffix='l1/src/qtys/impl_ntl.rs', path_sha256=digest(path),
                                       path_len=size, line=line, column=column))


def unwind(frame):
    return {k: v.hex() if isinstance(v, bytes) else [list(p) for p in v] if k == 'sites' else
            list(v) if isinstance(v, tuple) else v for k, v in frame.items() if k in (*frames.FIELDS, 'sites')}


def role_of(symbol):
    local = re.fullmatch(r'_ZN\d+subaccount(\d+)([a-z_]+)17h[0-9a-f]{16}E', symbol)
    if local and int(local[1]) == len(local[2]):
        return local[2]
    if symbol.startswith('rel.ro..Lanon.'):
        return 'location'
    if symbol.startswith('_R') and '5alloc7raw_vec12handle_error' in symbol:
        return 'handle_error'
    return symbol


def compile_one(work, copy, control):
    flags = ['rustc', '+1.95.0', '--target', HOST, '--edition=2021', '-Dwarnings', '--crate-name', 'subaccount',
             '--emit=obj', '-Copt-level=3', '-Coverflow-checks=yes', '--cfg', copy]
    if control:
        flags.extend(['--crate-type=lib', '-Ccodegen-units=1'])
    else:
        flags.extend(['--crate-type=bin', '-Ccodegen-units=16', '-Clto=thin', '-Csave-temps'])
    subprocess.run([*flags, '--out-dir', work, P / 'create.rs'], check=True, cwd=ROOT)
    objects = []
    for file in sorted(work.glob('subaccount*.o')):
        obj = frames.Object(file.read_bytes())
        for names, sec, pos, size in obj.functions():
            if 'create' not in names:
                continue
            require(pos == 0 and len(obj.section(sec)) == size, 'incomplete compiler symbol')
            rel = []
            location = None
            for off, (kind, sym, add) in sorted(obj.relocations(sec).items()):
                symbol = obj.symbol(sym)
                rel.append(dict(offset=off, width=4, kind=kind, addend=add, symbol=symbol))
                if role_of(symbol) == 'location':
                    _, _, child, value, _ = obj.syms[sym]
                    require(value == 0 and list(obj.relocations(child)) == [0], 'location section')
                    r, s, a = obj.relocations(child)[0]
                    _, _, ref, v, _ = obj.syms[s]
                    require((r, a + v) == (1, 0), 'source Location')
                    length, line, col = struct.unpack_from('<QII', obj.section(child), 8)
                    path = obj.section(ref)[:length]
                    require(path.endswith(b'create.rs'), 'source path')
                    location = dict(path=path.decode(), line=line, column=col)
            objects.append(dict(symbol='create', source_hex=obj.section(sec).hex(), relocations=rel,
                                compiled_frame=unwind(obj.frame(sec, pos)), location=location))
    result, = objects
    return result


def build():
    version = subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True)
    require(f'commit-hash: {REV}' in version and f'host: {HOST}' in version, 'Linux rustc 1.95.0')
    print(version.strip(), flush=True)
    scratch = ROOT / 'work/subaccount'
    scratch.mkdir(parents=True, exist_ok=True)
    results = []
    for copy in COPIES:
        passes = []
        for control in (False, False, True):
            with tempfile.TemporaryDirectory(dir=scratch) as temp:
                passes.append(compile_one(Path(temp), copy, control))
        require(passes[0] == passes[1], 'repeated compiler outputs differ')
        require(passes[0]['source_hex'] != passes[2]['source_hex'], 'unhelpful compiler control')
        results.append(dict(copy=copy, **passes[0], non_lto=passes[2]))
        print(copy, 'two independent builds agree on body, operands and unwind record', flush=True)
    return results


def place(source, relocations, start, mapping):
    """Fill only actual ET_REL operands, using their symbols and explicit addends."""
    offsets = [(o, k) for o, k, _ in fields(decode(source, start), start)]
    require([(r['offset'], r['kind']) for r in relocations] == offsets, 'relocation does not cover exact operand')
    data, bound, used = bytearray(source), [], {}
    for row in relocations:
        at, symbol = row['offset'], row['symbol']
        role = role_of(symbol)
        require(role in mapping, f'unexpected symbol {symbol}')
        kind, dest = mapping[role]
        require((row['kind'], row['width'], row['addend']) == (kind, 4, -4), 'relocation kind, width or addend')
        require(source[at:at+4] == bytes(4) and used.setdefault(role, symbol) == symbol, 'nonzero or ambiguous field')
        struct.pack_into('<i', data, at, dest + row['addend'] - (start + at))
        bound.append((role, kind, dest))
    require(set(used) == set(mapping), 'missing compiler symbol')
    return bytes(data), bound


def delta(left, right):
    # Equal-position comparison over the union of extents. No trimming,
    # alignment, equivalent-instruction substitutions or stack masks.
    equal, spans = 0, []
    for at in range(max(len(left), len(right))):
        if at < min(len(left), len(right)) and left[at] == right[at]:
            equal += 1
        elif spans and spans[-1][1] == at:
            spans[-1][1] += 1
        else:
            spans.append([at, at + 1])
    return dict(source_bytes=len(left), target_bytes=len(right), equal_positions=equal, difference_ranges=spans)


def rejection(function, reason):
    try:
        function()
    except ValueError:
        return
    raise ValueError('accepted ' + reason)


def counterexamples(copy, start, source, rel, body, bindings, sites):
    mapping = plan(copy)
    first, rest = rel[0], rel[1:]
    edits = [dict(kind=4), dict(offset=first['offset'] + 1), dict(width=8),
             dict(addend=0), dict(symbol='invalid_symbol')]
    for patch in edits:
        rejection(lambda: place(source, [dict(first, **patch), *rest], start, mapping), 'bad compiler operand')
    rejection(lambda: place(source, rest, start, mapping), 'missing compiler operand')
    # An ordinary relocation-only masked test would not distinguish a wrong
    # helper for either occurrence. Re-run the first fixture with the bad
    # binding and require the call contract to fail.
    wrong = dict(mapping, derive_key=mapping['append'])
    bad, _ = place(source, rel, start, wrong)
    require(body != bad and compare(bad, body, rel)['relocation_qualified'], 'wrong-slot discriminator')
    rejection(lambda: cases.Probe(copy, start, bad, bindings, sites).fixture(cases.Example('wrong-slot')),
              'wrong GOT target')
    # Flip the marker predicate or duplicate error number at the *decoded*
    # instruction. Only a private synthetic copy is changed.
    rows = decode(body, start)
    dup, = [i for i in rows if i.mnemonic == 'mov' and i.operands[0].type == x86.X86_OP_MEM
            and i.operands[-1].type == x86.X86_OP_IMM and i.operands[-1].imm == 231]
    flag, = [i for i in rows if i.mnemonic == 'cmp' and i.operands[0].type == x86.X86_OP_MEM
             and i.operands[-1].type == x86.X86_OP_IMM and i.operands[-1].imm == 1]
    altered = []
    for row, test in [(dup, cases.Example('duplicate', count=1, collision=True)), (flag, cases.Example('marker'))]:
        off = row.address - start + row.imm_offset
        changed = bytearray(body)
        changed[off] ^= 1
        rejection(lambda: cases.Probe(copy, start, changed, bindings, sites).fixture(test), test.label)
        altered.append(off)
    return dict(rejected_relocation_edits=len(edits) + 1, wrong_slot=mapping['append'][1],
                wrong_slot_byte_offsets=[j for j, pair in enumerate(zip(bad, body)) if pair[0] != pair[1]],
                rejected_code_edits=altered)


def assess(image, model, source_offset):
    copy = model['copy']
    start, size = COPIES[copy][:2]
    raw, original, bindings, links, route = target(image, copy)
    want = image.frame(start)
    src, rel = bytes.fromhex(model.pop('source_hex')), model['relocations']
    compiled = model['compiled_frame']
    require(model['symbol'] == 'create' and compiled['range'] == len(src), 'object extent')
    require((model['location'] is not None) == (copy == 'central'), 'Location applicability')
    placed, role_list = place(src, rel, start, plan(copy))
    require(role_list == bindings, 'different sequence of external references')
    rebuilt = decode(placed, start)
    first, native = cases.check(copy, start, raw, bindings, want['sites'], original)
    second, rust = cases.check(copy, start, placed, bindings, compiled['sites'], rebuilt)
    require(first == second, 'differential case failed')
    for stats in (native, rust):
        require(not stats['unseen_offsets'] and stats['observed_edges'] == 2 * stats['conditional_sites'],
                'unvisited code or conditional edge')
    negative = model['non_lto']
    require(bytes.fromhex(negative['source_hex']) != src, 'compiler control changed')
    metrics = compare(src, raw, rel) if size == len(src) else None
    require(placed == raw and metrics is not None and metrics['relocation_qualified'], 'full FDE placement')
    require([r['offset'] for r in rel] == [f['offset'] for f in links], 'operand locations')
    require(len(rebuilt) == len(original), 'instruction count')
    frame = unwind(want)
    differences = [k for k in frame if frame[k] != compiled[k]]
    require(all(k in ('range', 'sites', 'lsda', 'cfa') for k in differences), 'CIE/personality discrepancy')
    cfa_equiv = frame['cfa'] == compiled['cfa'] or frame['cfa'] + '00000000' == compiled['cfa']
    require(cfa_equiv and set(differences) <= {'cfa'}, 'unexpected unwind change')
    require(negative['compiled_frame']['range'] == len(bytes.fromhex(negative['source_hex'])), 'control extent')
    controls = counterexamples(copy, start, src, rel, placed, bindings, compiled['sites'])
    if placed == raw:
        total = 0
        for pos in range(len(placed)):
            for bit in range(8):
                mutation = bytearray(raw)
                mutation[pos] ^= 1 << bit
                require(placed != mutation, 'accepted changed target bit')
                total += 1
        controls['target_bit_flips'] = total
    model.update(start=start, end=start + size, source_offset=source_offset,
                 source_length=len(src), source_body_sha256=digest(src), target_hex=raw.hex(), target_sha256=digest(raw),
                 route=route, target_references=links, target_frame=frame,
                 frame_addresses={k: want[k] for k in ('fde', 'lsda_va', 'cie_va')},
                 compiled_instructions=len(rebuilt), target_instructions=len(original),
                 frame_differences=differences, cfa_equal_mod_four_nops=cfa_equiv,
                 raw_comparison=delta(src, raw), comparison=metrics,
                 placed_sha256=digest(placed), placed_comparison=delta(placed, raw), placed_equal=(placed == raw),
                 offline_original=native, offline_compiled=rust, controls=controls)
    print(f"  {metrics['raw_equal_bytes']} raw equal, {metrics['equal_non_relocation_bytes']} non-relocation bytes, "
          f"{controls['target_bit_flips']} target bit flips rejected")
    print(f'{copy} {start:#x}: {size} target bytes, {len(src)} compiled, {len(rel)} operand bindings, '
          f'placed equal {placed == raw}, differing unwind fields {differences}')
    print(f"  {native['cases']} differential cases, {native['unwind_cases']} cleanup injections, "
          f"{native['instructions_seen']}/{len(original)} target instructions, "
          f"{native['observed_edges']}/{2 * native['conditional_sites']} conditional edges, "
          f"{native['call_sites']} calls")
    return src


def window(row, idx):
    va = row['start']
    name = f"{row['copy']} create_sub_account handler ({va:#x})"
    return dict(id=f'node115-i3924-action-dispatch-subaccount-{va:x}', label='Action dispatch ' + name,
                target='node115', component='action-dispatch', start=va, end=row['end'],
                target_body_sha256=row['target_sha256'], evidence=str(P / 'records.json'),
                source_kind='first-party clean-room rebuild',
                boundary_basis='Complete node #115 FDE and rustc 1.95.0 STT_FUNC with every relocation independently bound',
                source=dict(path=str(P / 'rebuilt.hex'), encoding='hex', offset=row['source_offset'],
                            length=row['source_length'], body_sha256=row['source_body_sha256']),
                relocations=dict(path=str(P / 'records.json'), pointer=['records', idx, 'relocations']))


def archived():
    records = loads_evidence((HERE / 'records.json').read_bytes())['records']
    source = bytes.fromhex((HERE / 'rebuilt.hex').read_text())
    models = []
    for row in records:
        obj = {k: row[k] for k in ('copy', 'symbol', 'compiled_frame', 'location', 'relocations', 'non_lto')}
        at = row['source_offset']
        obj['source_hex'] = source[at:at + row['source_length']].hex()
        models.append(obj)
    return models


def verify(image, models, write):
    require([row['copy'] for row in models] == list(COPIES), 'copy set')
    bodies = bytearray()
    for row in models:
        bodies.extend(assess(image, row, len(bodies)))
    inputs = {str(P / n): digest((HERE / n).read_bytes()) for n in ('create.rs', 'verify.py', 'cases.py')}
    proof = dict(target_sha256=SHA, rustc=REV, inputs=inputs, bindings=binding_evidence(image), records=models)
    files = [(HERE / 'rebuilt.hex', bodies.hex() + '\n'),
             (HERE / 'records.json', json.dumps(proof, sort_keys=True, separators=(',', ':')) + '\n')]
    windows = [window(row, i) for i, row in enumerate(models) if row['placed_equal']]
    if windows:
        files.append((SHARD, json.dumps(dict(schema_version=1, windows=windows), separators=(',', ':'), sort_keys=True) + '\n'))
    else:
        require(not SHARD.exists(), 'unexpected unmatched shard')
    for path, data in files:
        if write:
            path.write_text(data)
        require(path.read_bytes() == data.encode(), 'archive mismatch ' + path.name)
        print(path.name, digest(data.encode()))
    print(len(windows), 'relocation-qualified bodies')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rebuild', action='store_true', help='compare two fresh Linux builds against the archive')
    parser.add_argument('--write', action='store_true', help='regenerate the archive from two fresh Linux builds')
    args = parser.parse_args()
    original_image = frames.load_target()
    require(digest(original_image.data) == SHA, '#115 digest')
    print(HERE.name, SHA, platform.system(), platform.machine(), 'Python', platform.python_version(),
          'Capstone', capstone.__version__, flush=True)
    verify(original_image, build() if args.rebuild or args.write else archived(), args.write)
