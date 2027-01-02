#!/usr/bin/env python3
"""RE-005 / issue #3912: codegen-unit placement of node #115's serialize_entry::<str, str> and its callees (MIT).

Static reads of the pinned ELF, of rustc objects and of their save-temps bitcode; nothing executes the node.

  python3 verify.py                 check records.json against node #115 (no build needed)
  python3 verify.py --probe         also compile ordprobe.rs with rustc 1.95.0 and check its emission order
  python3 verify.py --re010 DIR     also build the RE-010 harness binary `wide` with `separate-unit` at four
                                    codegen units into DIR (skipped when DIR/done exists) and re-derive its rows
  python3 verify.py --scan          also recount node #115's identical function bodies (about two minutes)
  python3 verify.py --generate --probe --re010 DIR --scan
                                    rewrite records.json from those runs
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import importlib.util
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
DISPATCH = ROOT / 'research/work-items/RE-005-node115-action-serialize-dispatch'
REPLAY = ROOT / 'research/work-items/RE-005-node115-serialize-entry-capture-replay'
RE010 = 'research/work-items/RE-010-alt-action-serializers'


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dispatch = _load('re005_dispatch_verify', DISPATCH / 'verify.py')  # Node, parse_object, is_visit_u8, require
ir_probe = _load('re005_capture_ir_probe', REPLAY / 'ir_probe.py')  # LLVM C API reader, signature, captures
require = dispatch.require

# Node #115 functions (VA, FDE size) and the legacy symbol path each one has in a rustc 1.95.0 build.
FUNCS = {
    'serialize_entry::<str, str>': (0x41B1AC0, 219, '_ZN10serde_core3ser12SerializeMap15serialize_entry'),
    'visit_u8 (first)': (0x41C5410, 121, '_ZN10serde_core2de7Visitor8visit_u8'),
    'write_str::<&mut W>': (0x41C6110, 1270, '_ZN3rmp6encode3str9write_str'),
    'write_str::<Vec<u8>>': (0x41C6610, 532, '_ZN3rmp6encode3str9write_str'),
    'visit_u8 (second)': (0x41C69B0, 121, '_ZN10serde_core2de7Visitor8visit_u8'),
    'Marker::to_u8': (0x3D52310, 78, '_ZN3rmp6marker6Marker5to_u8'),
    'finish_grow': (0x43BD550, 233, '_ZN5alloc7raw_vec20RawVecInner$LT$A$GT$11finish_grow'),
    'do_reserve_and_handle': (0x43BD910, 142, '_ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle'),
}
CALLS = {  # direct calls (offset in the caller, callee) of the three bodies this question is about
    'serialize_entry::<str, str>': [(0x30, 'write_str::<&mut W>'), (0x46, 'write_str::<Vec<u8>>'),
                                    (0x6F, 'write_str::<&mut W>'), (0x96, 'write_str::<Vec<u8>>')],
    'write_str::<Vec<u8>>': [(0x35, 'Marker::to_u8')] + [(o, 'do_reserve_and_handle')
                                                          for o in (0x144, 0x166, 0x18E, 0x1B6, 0x1DE, 0x202)],
    'write_str::<&mut W>': [(0xB6, 'finish_grow'), (0x120, 'Marker::to_u8')]
                           + [(o, 'finish_grow') for o in (0x1BD, 0x268, 0x300, 0x383, 0x3CF)]
                           + [(o, 'do_reserve_and_handle') for o in (0x41B, 0x458, 0x47C, 0x4A0, 0x4C4, 0x4E8)],
}
DUPLICATE_PAIR = (0x22F6600, 0x22F6AF0, 600)  # identical code and absolute referents, no LSDA
R1_BODY_SHA = 'ff6816182332640827050d705fd83c06baceefdea75b4a46365bbd2652f5da9b'  # capture-replay R1 = 0x41b1ac0
STAGES = ['input', 'after-rename', 'after-resolve', 'after-internalize', 'after-import', 'after-pm']
TRIPLE = 'x86_64-unknown-linux-gnu'
FIXED = Path('/tmp/node115-re010-action-serializers')  # the path RE-010's rebuild.py builds through


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def calls(node, start: int) -> list[tuple[int, int]]:
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    end = node.frames[start]['end']
    return [(i.address - start, int(i.op_str, 16)) for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(
        node.read(start, end - start), start) if i.mnemonic == 'call' and i.op_str.startswith('0x')]


def normalized(node, start: int) -> tuple[str, list]:
    """Body with every rip-relative and direct-branch field cleared, plus the absolute targets of those fields
    (offsets for targets inside the body)."""
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    end = node.frames[start]['end']
    body, targets, covered = bytearray(node.read(start, end - start)), [], 0
    for i in md.disasm(bytes(body), start):
        covered = i.address + i.size - start
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                tgt, off, n = i.address + i.size + op.mem.disp, i.disp_offset, i.disp_size
            elif op.type == X86_OP_IMM and (i.mnemonic.startswith('j') or i.mnemonic == 'call'):
                tgt, off, n = op.imm, i.imm_offset, i.imm_size
            else:
                continue
            at = i.address - start + off
            body[at:at + n] = bytes(n)
            targets.append((at, f'+{tgt - start:#x}' if start <= tgt < end else f'{tgt:#x}'))
    require(covered == end - start, f'{start:#x}: disassembly stops at +{covered:#x}')
    return body.hex(), targets


def static_checks(node) -> dict:
    out = {'functions': {}, 'calls': {}}
    for name, (va, size, path) in FUNCS.items():
        fde = node.frames.get(va)
        require(fde and fde['end'] - va == size, f'{name}: no {size} B FDE at {va:#x}')
        out['functions'][name] = {'va': f'{va:#x}', 'bytes': size, 'symbol_path': path,
                                  'sha256': sha(node.read(va, size))}
    # The two visit_u8 bodies are serde's default Visitor::visit_u8 (dispatch packet's code-shape test).
    for name in ('visit_u8 (first)', 'visit_u8 (second)'):
        require(dispatch.is_visit_u8(node, FUNCS[name][0]), f'{name} is not the default visit_u8 body')
    va = {name: v[0] for name, v in FUNCS.items()}
    for caller, expected in CALLS.items():
        got = calls(node, va[caller])
        require(got == [(o, va[c]) for o, c in expected], f'{caller}: calls {got}')
        out['calls'][caller] = [[f'+{o:#x}', c, f'{va[c]:#x}'] for o, c in expected]
    # write_str::<Vec<u8>> keeps its writer argument in r14 and hands that pointer to do_reserve_and_handle.
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    wv = va['write_str::<Vec<u8>>']
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(node.read(wv, FUNCS['write_str::<Vec<u8>>'][1]), wv))
    writes = [(i.address - wv, i.mnemonic, i.op_str) for i in ins
              if i.op_str.startswith(('r14,', 'r14d,')) or (i.mnemonic == 'pop' and i.op_str == 'r14')]
    require(writes[0] == (0x11, 'mov', 'r14, rdi') and all(m == 'pop' for _, m, _ in writes[1:]),
            f'write_str::<Vec<u8>> writes r14: {writes}')
    passes = []
    for k, i in enumerate(ins):
        if i.mnemonic == 'call' and i.op_str.startswith('0x') and int(i.op_str, 16) == va['do_reserve_and_handle']:
            setup = [j for j in ins[max(0, k - 6):k] if j.op_str.startswith(('rdi,', 'edi,'))]
            require(setup and (setup[-1].mnemonic, setup[-1].op_str) == ('mov', 'rdi, r14'),
                    f'call at +{i.address - wv:#x} does not pass the writer')
            passes.append(f'+{i.address - wv:#x}')
    require(len(passes) == 6, f'writer passed at {passes}')
    out['writer_to_do_reserve_and_handle'] = {'kept_in': 'r14 (mov r14, rdi at +0x11)', 'calls': passes}
    # Premise 1: rustc 1.95.0 emits a unit's functions in symbol-name order (ordprobe.rs, and the dispatch packet's
    # 275 adjacent pairs). Premise 2: LLD keeps each object's sections together, in input order. Under both, a later
    # address with a smaller name than an earlier one lies in a later unit.
    key = {name: v[2] for name, v in FUNCS.items()}
    require(key['visit_u8 (first)'] < key['serialize_entry::<str, str>'] and va['serialize_entry::<str, str>']
            < va['visit_u8 (first)'] < va['write_str::<&mut W>'] < va['write_str::<Vec<u8>>'],
            'no unit boundary between serialize_entry and write_str')
    require(key['visit_u8 (second)'] < key['write_str::<Vec<u8>>'] and va['write_str::<Vec<u8>>']
            < va['visit_u8 (second)'] < va['finish_grow'] < va['do_reserve_and_handle'],
            'no unit boundary between write_str and do_reserve_and_handle')
    require(va['Marker::to_u8'] < va['serialize_entry::<str, str>'], 'to_u8 is not before serialize_entry')
    out['unit_boundaries'] = [
        {'between': ['serialize_entry::<str, str>', 'write_str::<&mut W>'], 'witness': 'visit_u8 (first)'},
        {'between': ['write_str::<Vec<u8>>', 'do_reserve_and_handle'], 'witness': 'visit_u8 (second)'}]
    out['distances'] = {'to_u8 before write_str::<Vec<u8>>': va['write_str::<Vec<u8>>'] - va['Marker::to_u8'],
                        'do_reserve_and_handle after write_str::<Vec<u8>>':
                            va['do_reserve_and_handle'] - va['write_str::<Vec<u8>>']}
    # No linker folding: two separate copies with identical code and identical absolute referents.
    a, b, size = DUPLICATE_PAIR
    for s in (a, b):
        require(node.frames[s]['end'] - s == size and not node.frames[s].get('lsda'), f'{s:#x}: not a {size} B FDE')
    na, nb = normalized(node, a), normalized(node, b)
    require(na == nb and len(na[1]) > 0, 'duplicate pair differs')
    out['duplicate_pair'] = {'vas': [f'{a:#x}', f'{b:#x}'], 'bytes': size, 'lsda': None,
                             'relative_fields': len(na[1]), 'raw_equal': node.read(a, size) == node.read(b, size)}
    return out


def region_checks(node, rows: list, descents: list) -> None:
    """Registry-labelled upstream FDEs in the region (records.json; labels as of the recorded main commit)."""
    for start, size, _ in rows:
        s = int(start, 16)
        require(node.frames.get(s) and node.frames[s]['end'] - s == size, f'region row {start}: FDE differs')
    found = [rows[i][0] for i in range(1, len(rows))
             if rows[i][2] < rows[i - 1][2] and not rows[i - 1][2].startswith(rows[i][2])]
    require(found == descents, f'region descents {found}')


def scan(node, limit: int = 600) -> dict:
    if isinstance(limit, bool) or limit < 0:
        raise ValueError("scan limit must be non-negative")
    groups = collections.defaultdict(list)
    for s, f in node.frames.items():
        if f['end'] - s <= limit and not f.get('lsda'):
            groups[repr(normalized(node, s))].append(s)
    dup = [g for g in groups.values() if len(g) > 1]
    return {'limit_bytes': limit, 'functions': sum(len(g) for g in groups.values()), 'groups': len(dup),
            'members': sum(len(g) for g in dup)}


def probe() -> dict:
    out = ROOT / 'work/re005-unit-order'
    out.mkdir(parents=True, exist_ok=True)
    version = subprocess.run(['rustc', '+1.95.0', '--version'], capture_output=True, text=True, check=True).stdout
    require(version.startswith('rustc 1.95.0 (59807616e'), f'unexpected rustc: {version}')
    obj = out / 'ordprobe.o'
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Ccodegen-units=1', '--emit=obj',
                    '-o', str(obj), str(PACKET / 'ordprobe.rs')], check=True)
    data = obj.read_bytes()
    shoff = struct.unpack_from('<Q', data, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 58)
    hdr = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize) for i in range(shnum)]
    names = hdr[shstrndx][4]
    secs = [data[names + h[0]:].split(b'\0', 1)[0].decode() for h in hdr]
    text = [n for n in secs if n.startswith('.text.')]
    symbols = [re.sub(r'^\.text\.(unlikely\.)?', '', n) for n in text]
    require(symbols == sorted(symbols), 'ordprobe: emission order is not symbol-name order')
    local = [s for s in symbols if '8ordprobe' in s and 'source' in s]
    require([re.search(r'\d+([a-z]+)_', s.split('8ordprobe', 1)[1]).group(1) for s in local] == ['aa', 'zz', 'mm'],
            'ordprobe: local functions not in name order')
    return {'rustc': version.strip(), 'flags': '--edition=2021 -Copt-level=3 -Ccodegen-units=1 --emit=obj',
            'text_sections': text, 'source_order': ['zz_first_in_source', 'mm_second_in_source', 'aa_third_in_source']}


def re010(build: Path) -> dict:
    deps = build / TRIPLE / 'release/deps'
    if not (build / 'done').exists():
        env = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(build),
                   CARGO_PROFILE_RELEASE_CODEGEN_UNITS='4')
        FIXED.symlink_to(ROOT)  # fails while another build uses the path
        try:
            subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', TRIPLE,
                            '--manifest-path', str(FIXED / RE010 / 'harness/Cargo.toml'), '--features',
                            'separate-unit', '--bin', 'wide'], env=env, check=True)
        finally:
            FIXED.unlink()
        (build / 'done').write_text('ok\n')
    objects = sorted(deps.glob('wide-*.wide.*-cgu.*.rcgu.o'))
    require(objects, f'no wide objects under {deps}')
    hits = []
    for p in objects:
        for f in dispatch.parse_object(p, {}):
            if sha(f['body']) == R1_BODY_SHA:
                hits.append((p, f['symbol'], sorted({r['sym']['name'] for r in f['relocs'] if r['kind'] == 4})))
    require(hits, 'no 219 B serialize_entry body in the wide build')
    units = sorted({re.search(r'-(cgu\.\d+)\.rcgu', p.name).group(1) for p, _, _ in hits})
    require(len(units) == 1, f'219 B bodies in several units {units}')
    sysroot = subprocess.run(['rustc', '+1.95.0', '--print', 'sysroot'], capture_output=True, text=True,
                             check=True).stdout.strip()
    llvm = ir_probe.LLVM(str(max(Path(sysroot, 'lib').glob('libLLVM*.so*'), key=lambda q: q.stat().st_size)))
    stems = sorted({re.sub(r'\.rcgu\..*', '', q.name) for q in deps.glob('wide-*.wide.*-cgu.*.rcgu.thin-lto-input.bc')})
    text = {s: llvm.text(deps / f'{s}.rcgu.thin-lto-input.bc') for s in stems}

    def unit(stem):
        return re.search(r'(cgu\.\d+)$', stem).group(1)

    def home(sym):
        return [unit(s) for s in stems if (g := ir_probe.signature(text[s], sym)) and g[0] == 'define']

    entry_stem = re.sub(r'\.rcgu\.o$', '', hits[0][0].name)
    callees = sorted({c for _, _, cs in hits for c in cs if '9write_str' in c})
    vec = [c for c in callees if 'dereferenceable(24)' in ir_probe.signature(text[entry_stem], c)[1][0]]
    require(len(vec) == 1, f'write_str::<Vec<u8>> among {callees}')
    vec = vec[0]
    own = home(vec)
    require(len(own) == 1 and own[0] != units[0], f'write_str::<Vec<u8>> defined in {own}')
    own_stem = next(s for s in stems if unit(s) == own[0])
    rows = {'entry_unit': units[0], 'write_str_unit': own[0], 'write_str_vec_symbol': vec,
            'bodies_219': [[unit(re.sub(r'\.rcgu\.o$', '', p.name)), s, c] for p, s, c in hits]}
    stage_rows = []
    for stage in STAGES:
        ir = text[entry_stem] if stage == 'input' else llvm.text(deps / f'{entry_stem}.rcgu.thin-lto-{stage}.bc')
        g = ir_probe.signature(ir, vec)
        stage_rows.append([stage, g[0], ir_probe.captures(g[1][0])])
        if stage == 'after-pm':
            entry = ir_probe.signature(ir, hits[0][1])
            rows['compound_after_pm'] = ir_probe.captures(entry[1][1])
    rows['write_str_vec_in_entry_unit'] = stage_rows
    g = ir_probe.signature(text[own_stem], vec)
    rows['write_str_vec_own_unit_input'] = [g[0], ir_probe.captures(g[1][0])]
    lines = text[own_stem].splitlines()
    first = next(i for i, ln in enumerate(lines) if ln.startswith('define ') and f'@{vec}(' in ln)
    body = '\n'.join(lines[first + 1:lines.index('}', first)])
    called = sorted({m for m in re.findall(r'(?:call|invoke)[^@\n]*@"?([^"(\s]+)"?\(', body)
                     if not m.startswith('llvm.')})
    rows['write_str_vec_callees_input'] = [[c[:96], ir_probe.signature(text[own_stem], c)[0], home(c)] for c in called]
    for part in ('do_reserve_and_handle', 'to_u8'):
        require(any(part in c and k == 'define' for c, k, _ in rows['write_str_vec_callees_input']),
                f'{part} not defined in write_str::<Vec<u8>>\'s unit')
    return rows


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--probe', action='store_true')
    ap.add_argument('--re010', type=Path)
    ap.add_argument('--scan', action='store_true')
    ap.add_argument('--generate', action='store_true')
    args = ap.parse_args()
    records_path = PACKET / 'records.json'
    records = json.loads(records_path.read_text()) if records_path.exists() else {}
    node = dispatch.Node()
    got = {'static': static_checks(node)}
    region_checks(node, records['region']['rows'], records['region']['descents'])
    if args.probe:
        got['ordprobe'] = probe()
    if args.re010:
        got['re010_separate_unit_4'] = re010(args.re010.resolve())
    if args.scan:
        got['identical_bodies'] = scan(node)
    if args.generate:
        records.update(got)
        records_path.write_text(json.dumps(records, indent=1) + '\n')
        print(f'wrote {records_path.relative_to(ROOT)}')
        return
    for k, v in got.items():
        require(records.get(k) == v, f'{k}: differs from records.json:\n{json.dumps(v)[:3000]}')
    print('RE-005 serialize_entry unit order: static checks pass'
          + ''.join(f', {k} re-derived' for k in got if k != 'static'))


if __name__ == '__main__':
    main()
