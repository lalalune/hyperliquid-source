#!/usr/bin/env python3
"""RE-005 / issue #3912: verify the serialize_entry capture-replay packet against node #115.

Static reads of the pinned ELF and of rebuild objects; nothing here executes the node.

  python3 verify.py                    check records.json, sweep.tsv, sweep_ir.tsv and node #115 bytes
  python3 verify.py --build-dir DIR    also re-derive the IR rows, the replay-fidelity counts and the five
                                       replays from DIR/1 (16 codegen units) and DIR/ctx-1 (5), the builds
                                       RE-005-node115-action-serialize-dispatch/build.sh DIR makes (its
                                       second builds DIR/2 and DIR/ctx-2 must give identical bitcode)
  python3 verify.py --generate --build-dir DIR
                                       rewrite records.json from DIR
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
DISPATCH = ROOT / 'research/work-items/RE-005-node115-action-serialize-dispatch'


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dispatch = _load('re005_dispatch_verify', DISPATCH / 'verify.py')  # Node, parse_object, build_profile, ...
replay = _load('re005_capture_replay', PACKET / 'replay.py')
ir_probe = _load('re005_capture_ir_probe', PACKET / 'ir_probe.py')
byte_progress = dispatch.byte_progress
require = dispatch.require

WORK = ROOT / 'work/re005-capture-replay'
STEM = 're005_action_serialize.re005_action_serialize.'
BUILDS = {'1': 16, 'ctx-1': 5}
TWINS = {'1': '2', 'ctx-1': 'ctx-2'}  # build.sh's second, independent builds
# Pre-link (thin-lto-input) declarations and definitions behind write_str::<Vec<u8>>'s writer attribute.
CALLEES = [('cgu.03', 'write_marker::<Vec<u8>>', 'declare,no-captures-attribute'),
           ('cgu.03', 'Vec::<u8>::extend_from_slice', 'declare,no-captures-attribute'),
           ('cgu.11', 'do_reserve_and_handle', 'declare,no-captures-attribute'),
           ('cgu.04', 'do_reserve_and_handle', 'define,captures(none)')]
SE = ir_probe.NAMES['serialize_entry::<str, str>']
WV = ir_probe.NAMES['write_str::<Vec<u8>>']
WS = ir_probe.NAMES['write_str::<&mut FallibleWriter>']
TO_U8 = ir_probe.NAMES['Marker::to_u8']
SE_VA, WS_VA, WV_VA, UC_VA, TO_U8_VA, VISIT_U8_VA = 0x41B1AC0, 0x41C6110, 0x41C6610, 0x471C040, 0x3D52310, 0x41C5410
REASSESS_VA = 0x46D72C0  # unmatched in every 16-unit build (dispatch packet); not this packet's question
EXPERIMENTS = {  # build 1 module(s) replayed, edits
    'R0': ('cgu.07', []),
    'R1': ('cgu.07', [('captures-none', WV, 0)]),
    'R2': ('cgu.07', [('captures-none', WS, 0)]),
    'R3': ('all', [('captures-none', WV, 0)]),
    'R4': ('cgu.07', [('define', WV)]),
}
# Mangled-name prefixes behind the layout argument (rustc orders a codegen unit's upstream items by symbol name).
NAME_ORDER = ['_ZN10serde_core2de7Visitor8visit_u8', '_ZN10serde_core3ser12SerializeMap15serialize_entry',
              '_ZN3rmp6encode3str9write_str', '_ZN3rmp6marker6Marker5to_u8']
REGISTRY_LABELS = {VISIT_U8_VA: NAME_ORDER[0], TO_U8_VA: NAME_ORDER[3]}
GOT = {9, 41, 42}  # R_X86_64_GOTPCREL / GOTPCRELX / REX_GOTPCRELX: one 4-byte field, relaxation flavour only
SWEEP_COLUMNS = ['config', 'codegen_units', 'start_va', 'function', 'target_bytes', 'compiled', 'matched']
SWEEP_IR_COLUMNS = ['config', 'kind', 'where', 'value']
PACKET_FILES = ['README.md', 'ir_probe.py', 'records.json', 'replay.py', 'sweep.sh', 'sweep.tsv', 'sweep_ir.tsv',
                'verify.py']


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- objects

def objects(d: Path) -> list[Path]:
    return sorted(d.glob(STEM + '*-cgu.*.rcgu.o'))


def cgu(name: str) -> str:
    hit = re.search(r'-(cgu\.\d+)\.rcgu', name)
    if hit is None:
        raise ValueError('cgu not an rcgu object name: %r' % (name,))
    return hit.group(1)


def functions(paths) -> list[dict]:
    out = []
    for p in paths:
        out.extend(dispatch.parse_object(p, {}))  # per-object definitions: R4 defines write_str twice
    return out


def _kind(kind: int):
    return 'got' if kind in GOT else kind


def _symname(sym: dict) -> str:
    secs = sym['secs']
    return sym['name'] or (secs[sym['shndx']]['name'] if 0 < sym['shndx'] < len(secs) else '')


def _target(fn_symbol: str, r: dict):
    """A relocation's target: (symbol, addend) for a named symbol; for a section symbol (a constant or jump
    table, which have no symbol of their own) the section name, the referenced bytes from the referenced
    offset on, and the relocations inside them."""
    sym = r['sym']
    if sym['name']:
        return 'symbol', sym['name'], r['addend']
    sec = sym['secs'][sym['shndx']]
    off = max(r['addend'] + 4, 0)  # PC-relative fields: the same instruction bias applies on both sides
    inner = [(x['offset'] - off, _kind(x['kind']), _symname(x['sym']), x['addend'])
             for x in sym['relas'].get(sym['shndx'], []) if x['offset'] >= off]
    # Jump tables: rustc's target machine has -ffunction-sections and puts them in .rodata.<function>;
    # the C API's target machine cannot set that option and puts them in .rodata.
    name = '.rodata' if sec['name'] == '.rodata.' + fn_symbol else sec['name']
    return 'section', name, sec['data'][off:], inner


def relocations_match(a: dict, b: dict) -> bool:
    """b's relocations equal a's: offsets, kinds (GOTPCREL flavours as one), and targets; a section target of
    b must hold a's referenced bytes and inner relocations (b's section may continue past them)."""
    if [(r['offset'], _kind(r['kind'])) for r in a['relocs']] != [(r['offset'], _kind(r['kind'])) for r in b['relocs']]:
        return False
    for ra, rb in zip(a['relocs'], b['relocs']):
        ta, tb = _target(a['symbol'], ra), _target(b['symbol'], rb)
        if ta[0] != tb[0] or ta[1] != tb[1]:
            return False
        if ta[0] == 'symbol':
            if ta[2] != tb[2]:
                return False
        elif tb[2][:len(ta[2])] != ta[2] or [x for x in tb[3] if x[0] < len(ta[2])] != ta[3]:
            return False
    return True


def masked(f: dict) -> bytes:
    body = bytearray(f['body'])
    for r in f['relocs']:
        body[r['offset']:r['offset'] + 4] = bytes(4)
    return bytes(body)


def same_object(a: Path, b: Path) -> tuple[int, int]:
    """Functions of b (replay) equal to a's (rustc): same section name, same bytes outside relocation fields
    and matching relocations (relocations_match)."""
    fa = {f['symbol']: f for f in dispatch.parse_object(a, {})}
    fb = {f['symbol']: f for f in dispatch.parse_object(b, {})}
    require(sorted(fa) == sorted(fb), f'{b.name}: function set differs from rustc')
    return len(fa), sum(fa[s]['section'] == fb[s]['section'] and masked(fa[s]) == masked(fb[s])
                        and relocations_match(fa[s], fb[s]) for s in fa)


def comparator_controls(build: Path, replayed: Path) -> dict:
    """The fidelity comparison must reject a flipped body byte, a shifted relocation addend and a changed byte
    of a referenced constant, applied to the first replayed function that references both a named symbol and
    a constant."""
    for o in objects(build):
        fa = {f['symbol']: f for f in dispatch.parse_object(o, {})}
        for b in sorted(dispatch.parse_object(replayed / o.name, {}), key=lambda f: f['symbol']):
            named = [k for k, r in enumerate(b['relocs']) if r['sym']['name']]
            const = [k for k, r in enumerate(b['relocs']) if not r['sym']['name'] and _target(b['symbol'], r)[2]]
            if named and const:
                break
        else:
            continue
        a = fa[b['symbol']]
        require(masked(a) == masked(b) and relocations_match(a, b), 'control base differs')
        fields = {i for r in b['relocs'] for i in range(r['offset'], r['offset'] + 4)}
        body = bytearray(b['body'])
        body[next(i for i in range(len(body)) if i not in fields)] ^= 1
        require(masked(a) != masked(dict(b, body=bytes(body))), 'control: flipped body byte accepted')
        k = named[0]
        relocs = [dict(r, addend=r['addend'] + 1) if j == k else r for j, r in enumerate(b['relocs'])]
        require(not relocations_match(a, dict(b, relocs=relocs)), 'control: shifted addend accepted')
        k = const[0]
        r = b['relocs'][k]
        sym, off = r['sym'], max(r['addend'] + 4, 0)
        secs = list(sym['secs'])
        data = bytearray(secs[sym['shndx']]['data'])
        data[off] ^= 1
        secs[sym['shndx']] = dict(secs[sym['shndx']], data=bytes(data))
        relocs = [dict(x, sym=dict(sym, secs=secs)) if j == k else x for j, x in enumerate(b['relocs'])]
        require(not relocations_match(a, dict(b, relocs=relocs)), 'control: changed constant accepted')
        return {'function': b['symbol'], 'object_cgu': cgu(o.name), 'rejected': ['body byte', 'addend', 'constant']}
    raise AssertionError('no control function')


def body_record(f: dict) -> dict:
    return {'object_cgu': cgu(f['object']), 'bytes': len(f['body']), 'sha256': sha(f['body']),
            'hex': f['body'].hex(),
            'relocations': [{'offset': r['offset'], 'kind': r['kind'], 'addend': r['addend'],
                             'symbol': r['sym']['name'] or r['sym']['section']} for r in f['relocs']]}


def after_import(o: Path) -> Path:
    return o.with_name(o.name.replace('.rcgu.o', '.rcgu.thin-lto-after-import.bc'))


def libllvm() -> str:
    sysroot = subprocess.run(['rustc', '+1.95.0', '--print', 'sysroot'], check=True, capture_output=True,
                             text=True).stdout.strip()
    path = Path(sysroot) / 'lib/libLLVM.so.22.1-rust-1.95.0-stable'
    require(path.is_file(), f'missing {path}')
    return str(path)


# ---------------------------------------------------------------- derivation from builds

def derive(build_dir: Path, node) -> dict:
    lib = libllvm()
    rp = replay.Replayer(lib)
    out = {'after_import_sha256': {}, 'ir': {}, 'fidelity': {}, 'experiments': {}, 'name_order': {}}
    for name in BUILDS:
        build = build_dir / name
        objs = objects(build)
        require(len(objs) == BUILDS[name], f'{build}: {len(objs)} codegen-unit objects')
        for o in objs:
            digest = sha(after_import(o).read_bytes())
            twin = build_dir / TWINS[name] / o.name
            require(sha(after_import(twin).read_bytes()) == digest, f'{twin}: after-import bitcode differs')
            out['after_import_sha256'][f'{name}/{cgu(o.name)}'] = digest
        out['ir'][name] = ir_probe.probe(lib, build)
        out['name_order'][name] = dispatch.cgu_name_order(build)
        # Fidelity: every module replayed unedited equals rustc's own object.
        fid = WORK / f'fidelity-{name}'
        shutil.rmtree(fid, ignore_errors=True)
        fid.mkdir(parents=True)
        counts = {'modules': 0, 'functions': 0, 'equal': 0}
        for o in objs:
            rp.replay(str(after_import(o)), str(fid / o.name))
            n, e = same_object(o, fid / o.name)
            counts['modules'] += 1
            counts['functions'] += n
            counts['equal'] += e
        if name == '1':
            counts['controls'] = comparator_controls(build, fid)
        out['fidelity'][name] = counts
    build = build_dir / '1'
    llvm = ir_probe.LLVM(lib)
    out['callees'] = []
    for unit, key, _ in CALLEES:
        text = llvm.text(next(build.glob(f'{STEM}*-{unit}.rcgu.thin-lto-input.bc')))
        s = ir_probe.signature(text, ir_probe.NAMES[key])
        out['callees'].append([unit, key, f'{s[0]},{ir_probe.captures(s[1][0])}' if s else 'absent'])
    rustc_funcs = functions(objects(build))
    to_u8 = [f for f in rustc_funcs if f['symbol'].startswith(TO_U8)]
    require(len(to_u8) == 1, 'one Marker::to_u8 copy in the 16-unit build')
    out['to_u8'] = body_record(to_u8[0])
    calls = []
    for sym, start in ((WV, WV_VA), (WS, WS_VA)):
        f = next(f for f in rustc_funcs if f['symbol'] == sym)
        for r in f['relocs']:
            if r['sym']['name'] == to_u8[0]['symbol']:
                calls.append({'function': hex(start), 'compiled_symbol': sym, 'compiled_bytes': len(f['body']),
                              'object_cgu': cgu(f['object']), 'offset': r['offset'], 'kind': r['kind'],
                              'relocation_symbol': r['sym']['name']})
    out['to_u8_calls'] = calls
    for exp, (where, edits) in EXPERIMENTS.items():
        d = WORK / exp
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True)
        for o in objects(build):
            if where in ('all', cgu(o.name)):
                rp.replay(str(after_import(o)), str(d / o.name), edits, missing_ok=where == 'all')
            else:
                (d / o.name).symlink_to(o.resolve())
        funcs = functions(objects(d))
        se = [f for f in funcs if f['symbol'] == SE]
        require(len(se) == 1, f'{exp}: serialize_entry instances')
        rec = {'module': where, 'edits': [list(e) for e in edits], 'serialize_entry': body_record(se[0]),
               'profile': dispatch.profile_rows(dispatch.build_profile(node, funcs), 16)}
        wv = [f for f in funcs if f['symbol'] == WV and cgu(f['object']) == 'cgu.07']
        if wv:
            rec['write_str_vec_cgu07'] = body_record(wv[0])
        out['experiments'][exp] = rec
    return out


def compact_bodies(doc: dict) -> None:
    """Keep body hex only where a static check needs it; other bodies keep size and digest."""
    for name, rec in doc['experiments'].items():
        if name not in ('R0', 'R1'):
            rec['serialize_entry'].pop('hex')
            rec['serialize_entry'].pop('relocations')


# ---------------------------------------------------------------- static checks

def read_tsv(path: Path) -> list[dict]:
    with path.open(newline='') as fh:
        return list(csv.DictReader(fh, delimiter='\t'))


def node_body(node, start: int) -> bytes:
    return node.read(start, node.frames[start]['end'] - start)


def qualifies(rec: dict, target: bytes) -> bool:
    body = bytes.fromhex(rec['hex'])
    require(sha(body) == rec['sha256'] and len(body) == rec['bytes'], 'recorded body digest')
    if len(body) != len(target):
        return False
    rel = [{'offset': r['offset'], 'width': 4, 'kind': r['kind'], 'addend': r['addend']} for r in rec['relocations']]
    return byte_progress.compare(body, target, rel)['relocation_qualified']


def reloads(body: bytes) -> int:
    """`cmp qword ptr [r14], r13` instructions: re-checks of the compound's Option niche (i64::MIN) after a
    write; the whole body must decode."""
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, 0))
    require(ins and ins[-1].address + ins[-1].size == len(body), 'body does not decode to its end')
    return sum((i.mnemonic, i.op_str) == ('cmp', 'qword ptr [r14], r13') for i in ins)


def hits(profile: list[dict]) -> set:
    return {r['start_va'] for r in profile if r['matched'] == 'yes'}


def check_records(doc: dict, node) -> dict:
    every = [hex(start) for _, start, _ in dispatch.PROFILE]
    exps = doc['experiments']
    require(sorted(exps) == sorted(EXPERIMENTS), 'experiments')
    for name, (where, edits) in EXPERIMENTS.items():
        require(exps[name]['module'] == where and exps[name]['edits'] == [list(e) for e in edits], f'{name} edits')
        require([r['start_va'] for r in exps[name]['profile']] == every, f'{name} profile rows')
    se = {name: exps[name]['serialize_entry'] for name in exps}
    # R0 is rustc's own module (fidelity); R2 edits the other write_str and changes nothing.
    require(se['R0']['bytes'] == 222 and se['R2']['sha256'] == se['R0']['sha256'], 'R0/R2 serialize_entry')
    require(se['R3']['sha256'] == se['R1']['sha256'] == se['R4']['sha256'] and se['R1']['bytes'] == 219,
            'R1/R3/R4 serialize_entry')
    target = node_body(node, SE_VA)
    require(len(target) == 219 and qualifies(se['R1'], target) and not qualifies(se['R0'], target),
            'node 0x41b1ac0 against R1 and R0')
    require(reloads(bytes.fromhex(se['R0']['hex'])) == 2 and reloads(bytes.fromhex(se['R1']['hex'])) == 1
            and reloads(target) == 1, 'niche re-checks: R0 two, R1 and node 0x41b1ac0 one')
    wv = exps['R4']['write_str_vec_cgu07']
    require(wv['bytes'] == 532 and qualifies(wv, node_body(node, WV_VA)), 'R4 write_str::<Vec<u8>> in cgu.07')
    require(all('write_str_vec_cgu07' not in exps[n] for n in ('R0', 'R1', 'R2', 'R3')), 'write_str only in R4')
    main = {r['start_va'] for r in json.loads((DISPATCH / 'records.json').read_text())['build_profiles']['main']
            if r['matched']}
    require(main == set(every) - {hex(SE_VA), hex(REASSESS_VA)}, 'dispatch 16-unit profile')
    for name in ('R0', 'R2'):
        require(hits(exps[name]['profile']) == main, f'{name} profile')
    for name in ('R1', 'R3', 'R4'):
        require(hits(exps[name]['profile']) == main | {hex(SE_VA)}, f'{name} profile')
    # Replay fidelity: every function of every module of both builds.
    for name, n in BUILDS.items():
        f = doc['fidelity'][name]
        require(f['modules'] == n and f['functions'] == f['equal'] > 0, f'fidelity {name}')
    require(doc['fidelity']['1']['controls']['rejected'] == ['body byte', 'addend', 'constant'], 'controls')
    for name in BUILDS:
        o = doc['name_order'][name]
        require(o['objects'] == BUILDS[name] and o['adjacent_pairs'] > 0 and o['descending_pairs'] == 0,
                f'name order {name}')
    return {name: sorted(hits(exps[name]['profile'])) for name in exps}


def check_ir(doc: dict) -> None:
    ir = {name: {(k, w): v for k, w, v in rows} for name, rows in doc['ir'].items()}
    b16, b5 = ir['1'], ir['ctx-1']
    require(b16[('placement', 'serialize_entry::<str, str>')] == 'cgu.07:external'
            and b16[('placement', 'write_str::<Vec<u8>>')] == 'cgu.03:external'
            and b16[('placement', 'write_marker::<Vec<u8>>')] == 'cgu.05:external'
            and b16[('placement', 'Marker::to_u8')] == 'cgu.05:internal', '16-unit placement')
    require(b16[('write_str', 'entry cgu.07 after-import')] == 'available_externally,no-captures-attribute'
            and b16[('write_str', 'own cgu.03 input')] == 'no-captures-attribute'
            and b16[('write_str', 'own cgu.03 after-pm')] == 'captures(none)'
            and b16[('compound', 'entry cgu.07 after-pm')] == 'no-captures-attribute', '16-unit attributes')
    require(b5[('placement', 'serialize_entry::<str, str>')] == b5[('placement', 'write_str::<Vec<u8>>')]
            == 'cgu.2:external' and b5[('write_str', 'entry cgu.2 after-import')] == 'define,no-captures-attribute'
            and b5[('write_str', 'entry cgu.2 after-pm')] == 'define,captures(none)'
            and b5[('compound', 'entry cgu.2 after-pm')] == 'captures(none)', '5-unit attributes')
    require(doc['callees'] == [list(c) for c in CALLEES], 'pre-link callee attributes')


def check_layout(doc: dict, node) -> None:
    require(TO_U8_VA < SE_VA < VISIT_U8_VA < WS_VA < WV_VA, 'address order')
    require(NAME_ORDER == sorted(NAME_ORDER), 'mangled-name order')
    to_u8 = doc['to_u8']
    require(qualifies(to_u8, node_body(node, TO_U8_VA)) and not to_u8['relocations'] and to_u8['bytes'] == 78,
            'node 0x3d52310 is the 16-unit Marker::to_u8 copy')
    calls = doc['to_u8_calls']
    require(sorted(c['function'] for c in calls) == sorted([hex(WS_VA), hex(WV_VA)]), 'to_u8 call sites')
    for c in calls:
        start, off = int(c['function'], 16), c['offset']
        require(c['kind'] == 4 and c['relocation_symbol'].startswith(TO_U8 + '.llvm.')
                and c['object_cgu'] == 'cgu.03', 'compiled to_u8 call is to the promoted cgu.05 copy')
        require(node.read(start + off - 1, 1) == b'\xe8' and start + off + 4 + node.i32(start + off) == TO_U8_VA,
                f'node {c["function"]}+{off} calls 0x3d52310')
    require(dispatch.is_visit_u8(node, VISIT_U8_VA), '0x41c5410 has the default Visitor::visit_u8 shape')
    windows = byte_progress.load_registry(ROOT)['windows']
    for va, prefix in REGISTRY_LABELS.items():  # the shared registry's labels of these node #115 windows
        labels = [w['label'] for w in windows if w.get('target') == 'node115' and w.get('start') == va]
        require(labels and all(prefix in label for label in labels), f'registry label at {va:#x}')


def sweep_summary() -> dict:
    """Which swept builds reproduce serialize_entry, serialize_unit_struct and both write_str, and in which
    ThinLTO builds serialize_entry's compound argument ends up captures(none) after the post-link pipeline."""
    rows = read_tsv(PACKET / 'sweep.tsv')
    require(rows and list(rows[0]) == SWEEP_COLUMNS, 'sweep columns')
    every = [hex(start) for _, start, _ in dispatch.PROFILE]
    by, ir = {}, {}
    for r in rows:
        by.setdefault(r['config'], []).append(r)
    for r in read_tsv(PACKET / 'sweep_ir.tsv'):
        require(list(r) == SWEEP_IR_COLUMNS, 'sweep_ir columns')
        ir.setdefault(r['config'], {})[(r['kind'], r['where'])] = r['value']
    require(sorted(ir) == sorted(c for c in by if not c.endswith('-fat')), 'sweep_ir configs')
    out = {'configs': len(by), 'thin_configs': len(ir), 'serialize_entry': [], 'unit_struct': [],
           'both_write_str': [], 'all_three': [], 'compound_captures_none': [], 'serialize_entry_219': []}
    for config, rs in by.items():
        require([r['start_va'] for r in rs] == every, f'{config} rows')
        hit = {r['start_va'] for r in rs if r['matched'] == 'yes'}
        se, uc, ws = hex(SE_VA) in hit, hex(UC_VA) in hit, {hex(WS_VA), hex(WV_VA)} <= hit
        for key, flag in (('serialize_entry', se), ('unit_struct', uc), ('both_write_str', ws),
                          ('all_three', se and uc and ws)):
            if flag:
                out[key].append(config)
        if config in ir:
            if [v for (k, _), v in ir[config].items() if k == 'compound'] == ['captures(none)']:
                out['compound_captures_none'].append(config)
            if '219@' in next(r['compiled'] for r in rs if r['start_va'] == hex(SE_VA)):
                out['serialize_entry_219'].append(config)
    return out


def check_sweep(doc: dict) -> dict:
    summary = sweep_summary()
    require(not summary['all_three'], 'a swept build reproduces serialize_entry, its caller and both callees')
    # In every swept ThinLTO build serialize_entry compiles to 219 B exactly when its compound argument ends up
    # captures(none), and to 219 B exactly when it matches 0x41b1ac0.
    require(summary['serialize_entry_219'] == summary['compound_captures_none'], '219 B iff captures(none)')
    require(set(summary['serialize_entry']) == set(summary['serialize_entry_219']), '219 B iff matched')
    require(doc['sweep'] == summary, 'records sweep summary')
    return summary


def check_manifest() -> None:
    lines = (PACKET / 'MANIFEST.sha256').read_text().splitlines()
    listed = {}
    for line in lines:
        digest, name = line.split('  ', 1)
        listed[name] = digest
    require(sorted(listed) == sorted(PACKET_FILES), 'MANIFEST file list')
    for name, digest in listed.items():
        require(sha((PACKET / name).read_bytes()) == digest, f'MANIFEST digest of {name}')


def verify(build_dir: Path | None) -> None:
    node = dispatch.Node()  # checks the node #115 SHA-256
    doc = json.loads((PACKET / 'records.json').read_text())
    require(doc['target_sha256'] == dispatch.TARGET_SHA256 and doc['work_item'] == PACKET.name, 'header')
    for va, n in ((SE_VA, 219), (WS_VA, 1270), (WV_VA, 532), (UC_VA, 283), (TO_U8_VA, 78)):
        require(node.frames[va]['end'] - va == n, f'FDE {va:#x}')
    hit = check_records(doc, node)
    check_ir(doc)
    check_layout(doc, node)
    sweep = check_sweep(doc)
    check_manifest()
    if build_dir is not None:
        fresh = derive(build_dir, node)
        compact_bodies(fresh)
        for key in fresh:
            require(fresh[key] == doc[key], f'{key} differs when re-derived from {build_dir}')
    print(f'node #115 {dispatch.TARGET_SHA256[:12]}: serialize_entry 0x41b1ac0 (219 B) matched by replays '
          f'{[n for n in hit if hex(SE_VA) in hit[n]]}; unmatched in {[n for n in hit if hex(SE_VA) not in hit[n]]}')
    print(f'replay fidelity: ' + ', '.join(f'{n}: {doc["fidelity"][n]["equal"]}/{doc["fidelity"][n]["functions"]} '
                                          f'functions in {doc["fidelity"][n]["modules"]} modules' for n in BUILDS))
    print(f'sweep: {sweep["configs"]} builds, serialize_entry in {len(sweep["serialize_entry"])}, '
          f'serialize_unit_struct in {len(sweep["unit_struct"])}, both write_str in {len(sweep["both_write_str"])}, '
          f'all three in {len(sweep["all_three"])}')
    print('re-derived from ' + str(build_dir) if build_dir else 'static checks only (no --build-dir)')


def generate(build_dir: Path) -> None:
    node = dispatch.Node()
    doc = {'work_item': PACKET.name, 'task': 'RE-005', 'issue': 3912, 'target_binary': dispatch.TARGET_REL,
           'target_sha256': dispatch.TARGET_SHA256,
           'toolchain': dispatch.TOOLCHAIN + '; LLVM 22.1.2 (its lib/libLLVM.so.22.1-rust-1.95.0-stable)',
           'builds': {'1': 'dispatch build.sh: action_serialize.rs, 16 codegen units',
                      'ctx-1': 'dispatch build.sh: action_serialize.rs + entry_context.rs, 5 codegen units'},
           'pipeline': {'llvm_args': [a.decode() for a in replay.LLVM_ARGS[1:]], 'passes': replay.PIPELINE.decode(),
                        'cpu': replay.CPU.decode(), 'triple': replay.TRIPLE.decode()}}
    doc.update(derive(build_dir, node))
    compact_bodies(doc)
    doc['sweep'] = sweep_summary()
    (PACKET / 'records.json').write_text(json.dumps(doc, indent=1) + '\n')
    print(f'wrote {PACKET / "records.json"}')


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--generate', action='store_true')
    ap.add_argument('--build-dir', type=Path)
    a = ap.parse_args()
    if a.generate:
        require(a.build_dir is not None, '--generate needs --build-dir')
        generate(a.build_dir)
    else:
        verify(a.build_dir)


if __name__ == '__main__':
    main()
