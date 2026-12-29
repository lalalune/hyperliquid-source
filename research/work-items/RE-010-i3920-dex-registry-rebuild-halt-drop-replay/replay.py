#!/usr/bin/env python3
"""Rebuild licensed Rust models; statically compare #115. No target execution."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import sys
import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
from symbol_graph import archived, controls as symbol_controls, graph, require
PRIOR = HERE.parent / 'RE-010-node115-error-drop-copies'
spec = importlib.util.spec_from_file_location('error_copies', PRIOR / 'verify.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
START = 0x42320d0
PLAN = m.operands((0x7c7828, 0x7c7a98, 0x7c7b90, 0x7c7b00), 0x4232440, 0x4233f10)
m.base.TARGETS = {START: ('halt_error_drop', m.PATTERN, PLAN)}
m.base.COPIES = {START: 'halt'}

def build(tmp, name, anchor=True, mutant=False):
    model = tmp / name
    m.prepare(model)
    manifest = (model / 'Cargo.toml').read_text(encoding="utf-8")
    # Resolve tracked path dependencies relative to their original manifest,
    # rather than depending on the scratch directory's depth or checkout path.
    manifest = re.sub(r'path = "(../../../[^"]+)"',
        lambda x: 'path = "' + str((PRIOR / x[1]).resolve()) + '"', manifest)
    (model / 'Cargo.toml').write_text(manifest, encoding="utf-8")
    if anchor:
        with (model / 'src/lib.rs').open('a') as out:
            out.write('\n' + (HERE / 'io_anchor.rs').read_text(encoding="utf-8"))
    if mutant:
        p = model / 'src/tags.rs'
        text = p.read_text(encoding="utf-8")
        assert text.count('E62(String)') == 1
        p.write_text(text.replace('E62(String)', 'E62([u64; 3])'), encoding="utf-8")
    env = dict(os.environ, CARGO_BUILD_JOBS='2', CARGO_INCREMENTAL='0',
               CARGO_TARGET_DIR=str(tmp / 'target'))
    subprocess.run(m.FLAGS + ['--cfg', name], cwd=model, env=env, check=True)
    out = model / 'objects'
    out.mkdir()
    subprocess.run(['ar', 'x', str(tmp / 'target/release/libnode115_error_drop.a')], cwd=out, check=True)
    rows, helpers = [], []
    for path in sorted(out.glob('node115_error_drop-*.node115_error_drop.*.o')):
        obj = m.last.Object(path.read_bytes())
        rows += [dict(r, copy='halt') for r in m.functions(obj)]
        for symbol, index, value, size in obj.functions:
            if not ('drop_in_place' in symbol and ('std..io..error..Error' in symbol or 'node115_error_drop..tm..T' in symbol)):
                continue
            assert value == 0
            (_, body, _, cie, cfi, lsda), = [r for r in m.u.object_frames(obj, {size}) if r[0] == symbol]
            relocations = [dict(offset=p, width=4, kind=k, symbol=s, addend=a)
                          for p,k,s,_,_,a in m.last.relocations(obj, obj.sections[index]['name'])]
            helpers.append(dict(symbol=symbol, body=body.hex(), relocations=relocations,
                                cie=cie.hex(), cfi=cfi.hex(), lsda=lsda and lsda.hex(), data={}))
    assert len(rows) == 1 and len(helpers) == 2
    return rows, helpers

def rejected(fn):
    try:
        fn()
    except (ValueError, AssertionError):
        return
    raise AssertionError('negative control accepted')

def compare_helpers(helpers, frames, names, stubs):
    # Independently compare both direct Rust callees from the same fresh build.
    helper_records = []
    for row in sorted(helpers, key=lambda r:r['symbol']):
        start = 0x4232440 if 'std..io..error..Error' in row['symbol'] else 0x4233f10
        plan = [m.FREE] * (len(row['relocations'])-1) + [m.base.RESUME]
        held = frames.get(start)
        target = frames.read(start, held['size'])
        assert m.base.place(frames, names, stubs, start, plan, row) == target
        assert m.u.compare(held, frames.read, bytes.fromhex(row['cie']), bytes.fromhex(row['cfi']),
                           row['lsda'] and bytes.fromhex(row['lsda'])) == 0
        helper_records.append(dict(start=hex(start), end=hex(start+len(target)),
            target_sha256=m.d.digest(target), comparison=m.d.compare(bytes.fromhex(row['body']),target,row['relocations'])))
    return helper_records


def verify_archive(frames, names, stubs):
    saved = archived(HERE)
    records = m.check(frames, saved['objects'])
    for entry in records:
        entry['body'] = entry['body'].hex()
    require(records == saved['records'], 'archived FDE replay')
    require(compare_helpers(saved['helpers'], frames, names, stubs) == saved['helper_comparisons'],
            'archived helper comparison')
    graph(saved)
    symbol_controls(saved)
    return saved


def main(record=False):
    frames = m.u.Frames(m.d.read_target(m.d.NODE.read_bytes()))
    assert frames.get(0x2913750)['size'] == 0x2914169 - 0x2913750
    assert frames.get(0x2bee760)['size'] == 0x2beecce - 0x2bee760
    assert frames.get(START)['size'] == 842
    names, stubs = m.base.imports(frames.image)
    saved = verify_archive(frames, names, stubs)
    work = ROOT / 'work'
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='dex-halt-drop-', dir=work) as scratch:
        tmp = Path(scratch)
        bad, _ = build(tmp, 'promoted', anchor=False)
        placed_bad = m.base.place(frames, names, stubs, START, PLAN, bad[0])
        native = frames.read(START, frames.get(START)['size'])
        differences = [i for i,(a,b) in enumerate(zip(placed_bad, native)) if a != b]
        assert len(placed_bad) == len(native) == 842
        assert differences == [300, 301, 381, 382, 449]
        rejected(lambda: m.check(frames, bad))
        rows, helpers = build(tmp, 'addressed')
        records = m.check(frames, rows)
        again, again_helpers = build(tmp, 'repeat')
        assert rows == again and helpers == again_helpers
        mutant, _ = build(tmp, 'unowned_string', mutant=True)
        rejected(lambda: m.check(frames, mutant))
    helper_records = compare_helpers(helpers, frames, names, stubs)
    # Replay hardening: independently attack actual relocation kinds and operands.
    relocation_controls = 0
    for i, field in enumerate(rows[0]['relocations']):
        changed = copy.deepcopy(rows)
        changed[0]['relocations'][i]['kind'] = 0
        rejected(lambda: m.check(frames, changed))
        relocation_controls += 1
        changed = copy.deepcopy(rows)
        b = bytearray.fromhex(changed[0]['body'])
        b[field['offset']] = 1
        changed[0]['body'] = b.hex()
        rejected(lambda: m.check(frames, changed))
        relocation_controls += 1
        if PLAN[i][1] != m.DATA:
            changed = copy.deepcopy(rows)
            changed[0]['relocations'][i]['addend'] += 1
            rejected(lambda: m.check(frames, changed))
            relocation_controls += 1
    helper_controls = 0
    for row in helpers:
        start = 0x4232440 if 'std..io..error..Error' in row['symbol'] else 0x4233f10
        plan = [m.FREE] * (len(row['relocations'])-1) + [m.base.RESUME]
        target = frames.read(start, frames.get(start)['size'])
        def check_helper(candidate):
            assert len(bytes.fromhex(candidate['body'])) == len(target)
            assert m.base.place(frames, names, stubs, start, plan, candidate) == target
        for body in (row['body'][:-2], row['body']+'00'):
            changed = copy.deepcopy(row)
            changed['body'] = body
            rejected(lambda: check_helper(changed))
            helper_controls += 1
        fields = {p for f in row['relocations'] for p in range(f['offset'], f['offset']+4)}
        for pos in range(len(target)):
            if pos in fields:
                continue
            changed = copy.deepcopy(row)
            b = bytearray.fromhex(row['body']); b[pos] ^= 1; changed['body'] = b.hex()
            rejected(lambda: check_helper(changed))
            helper_controls += 1
    assert relocation_controls == 44 and helper_controls == 403
    print('Additional controls: 44 relocation corruptions and 403 helper byte/extent corruptions rejected')
    # Reject a plausible truncated prefix and a padded body, not just mutations.
    for body in (rows[0]['body'][:-2], rows[0]['body'] + '00'):
        changed = copy.deepcopy(rows)
        changed[0]['body'] = body
        rejected(lambda: m.check(frames, changed))
    # Full-body comparison rejects each non-relocation instruction-byte mutation.
    fields = {p for f in rows[0]['relocations'] for p in range(f['offset'], f['offset']+4)}
    for p in range(842):
        if p in fields:
            continue
        changed = copy.deepcopy(rows)
        b = bytearray.fromhex(changed[0]['body']); b[p] ^= 1; changed[0]['body'] = b.hex()
        rejected(lambda: m.check(frames, changed))
    for pos, data in rows[0]['data'].items():
        for i in range(len(data['table'])):
            changed = copy.deepcopy(rows)
            changed[0]['data'][pos]['table'][i] += 1
            rejected(lambda: m.check(frames, changed))
    # Redirect all three I/O calls to the already-matched, value-ABI sibling.
    wrong_plan = m.operands((0x7c7828,0x7c7a98,0x7c7b90,0x7c7b00),0x44e1180,0x4233f10)
    assert m.base.place(frames,names,stubs,START,wrong_plan,rows[0]) != native
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    observations = []
    for start,end in [(START,START+842),(0x2913f35,0x2913f3a),(0x2bee8a4,0x2bee8ae),(0x2beec61,0x2beec6b)]:
        body = frames.read(start,end-start)
        ins = list(md.disasm(body,start))
        assert sum(i.size for i in ins) == len(body)
        observations.append(dict(start=hex(start),end=hex(end),sha256=m.d.digest(body),bytes=body.hex(),
            instructions=[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins]))
    assert observations[1]['instructions'] == ['2913f35 e826a82d00 call 0x2bee760']
    assert observations[2]['instructions'][-1].endswith('call 0x42320d0')
    assert observations[3]['instructions'][-1].endswith('call 0x42320d0')
    for r in records: r['body'] = r['body'].hex()
    sources = {str((PRIOR/n).resolve().relative_to(ROOT)):m.d.digest((PRIOR/n).read_bytes()) for n in m.SOURCES}
    sources['io_anchor.rs'] = m.d.digest((HERE/'io_anchor.rs').read_bytes())
    result = dict(target_sha256=m.d.SHA,sources=sources,objects=rows,helpers=helpers,records=records,
        helper_comparisons=helper_records,observations=observations,
        promoted_control=dict(body=bad[0]['body'],placed_difference_offsets=differences),
        controls=dict(instruction_mutations=778,jump_table_mutations=sum(len(x['table']) for x in rows[0]['data'].values()),
                      promoted_abi=True,unowned_string=True,wrong_callee=True,two_builds=True))
    encoded = json.dumps(result,indent=1)+'\n'
    live = json.loads(encoded)
    old_names, old = graph(saved)
    live_names, current = graph(live)
    require(json.dumps(old, indent=1) == json.dumps(current, indent=1),
            'changed evidence beyond exact function disambiguators')
    require(set(old_names) == set(live_names), 'function inventory')
    symbol_controls(live)
    receipt = Path(tempfile.mkdtemp(prefix='dex-halt-proof-', dir=work))
    (receipt / 'comparison.json').write_text(encoded, encoding="utf-8")
    print('Archive and live object graphs verified, 22 symbol controls each')
    print('Fresh report:', receipt.relative_to(ROOT))
    print('node115',m.d.SHA)
    print('842-byte FDE: raw 788/842; non-relocation 778/778; 16 real relocations; 4 complete tables')
    print('209-byte I/O drop and 226-byte nested drop: complete fresh compiler comparisons, CFI/LSDA checked')
    print('Two fresh source builds equal; ABI, ownership, callee, 778 instruction-byte and 225 table controls rejected')
    print('Both full-body boundary controls rejected: 841 and 843 bytes')
    print('PASS: static only; no captured instructions executed; no tracked files rewritten')

if __name__ == '__main__':
    main()
