#!/usr/bin/env python3
"""MIT. Fresh offline Rust build and complete lower creation helper comparison.
Only source is compiled; neither captured nor newly built executables are run.
"""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_MEM

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKETS = HERE.parent
PROBE = PACKETS / 'RE-001-node115-upper-l1map-row-drops'
START, END, CALLER = 0x26de670, 0x26de81c, 0x2c3d6a0
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('vault_entry_ops', PACKETS / 'RE-001-node115-alt-l1map-ops/rebuild.py')
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)
ops.HERE = PROBE
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def need(condition, message):
    if not condition:
        raise ValueError(message)


def instructions(target, start):
    body = target.body(start)
    rows = list(MD.disasm(body, start))
    need(sum(i.size for i in rows) == len(body), 'incomplete decode')
    return rows


def record(i):
    return [hex(i.address), i.bytes.hex(), (i.mnemonic + ' ' + i.op_str).rstrip()]


def caller_check(target):
    ins = instructions(target, CALLER)
    hits = [n for n, i in enumerate(ins) if i.mnemonic == 'call' and i.op_str == hex(START)]
    need(len(hits) == 1, 'caller edge count')
    at = hits[0]
    rows = ins[at-3:at+1]
    need([i.address for i in rows] == [0x2c3ddf1, 0x2c3ddf9, 0x2c3de01, 0x2c3de09], 'caller coordinates')
    need([(i.mnemonic, i.op_str) for i in rows[:3]] == [
        ('lea', 'rdi, [rsp + 0xb0]'), ('lea', 'rsi, [rsp + 0x1a0]'),
        ('lea', 'rdx, [rsp + 0x310]')], 'caller buffers')
    return [record(i) for i in rows]


def compare(target, code, links, table, expected=None):
    need(target.fdes[START]['end'] == END, 'exact FDE extent')
    body, operands = ops.compare(target, START, code, links, table)
    if expected is not None:
        need(operands == expected, 'resolved operand identity')
    return body, operands


def mutate(target, address, replacement):
    out = copy.copy(target)
    at = target.offset(address)
    out.data = target.data[:at] + replacement + target.data[at+len(replacement):]
    return out


def reject(fn, label):
    try:
        fn()
    except (ValueError, KeyError, UnicodeError, struct.error):
        return
    raise AssertionError('control accepted: ' + label)


def build(directory, log):
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory), CARGO_BUILD_JOBS='2',
               CARGO_INCREMENTAL='0', RUSTFLAGS='-Csymbol-mangling-version=v0 -Csave-temps')
    command = ['cargo', '+1.95.0', 'build', '--manifest-path', str(PROBE / 'Cargo.toml'),
               '--offline', '--locked', '--release', '--jobs', '2', '--bin', 'l1map_operations_sweep27']
    with log.open('w') as stream:
        subprocess.run(command, cwd=ROOT, env=env, stdout=stream, stderr=subprocess.STDOUT, check=True)
    selected = json.loads((PROBE / 'records.json').read_text(encoding="utf-8"))['functions'][15]['symbol']
    found = ops.functions(directory)
    need(selected in found, 'selected source function absent')
    return selected, ops.describe(found[selected])


def main():
    target = ops.insert.Target()
    need(target.fdes[START]['end'] == END, 'FDE boundary')
    compiler = subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
    need(compiler.startswith('rustc 1.95.0 '), 'compiler')
    (ROOT / 'work').mkdir(exist_ok=True)
    # Distinct fresh build roots; Cargo is offline and at most two jobs run.
    with tempfile.TemporaryDirectory(prefix='vault-entry-r8-', dir=ROOT / 'work') as scratch:
        scratch = Path(scratch)
        built = []
        for n in range(2):
            print('fresh source build', n+1, flush=True)
            symbol, entry = build(scratch / str(n), scratch / f'build-{n}.log')
            built.append(entry)
        need(built[0] == built[1], 'two builds disagree in body/relocations/LSDA')
    code, links, table = built[0]
    body, operands = compare(target, code, links, table)
    caller = caller_check(target)
    masked = {j for r in links for j in range(r['offset'], r['offset']+4)}
    need(len(body) == 428 and len(masked) == 52 and len(table) == 48, 'comparison denominator')
    # Every unmasked instruction byte is checked, not a selected-instruction sample.
    for n in range(len(body)):
        if n not in masked:
            bad = mutate(target, START+n, bytes([body[n] ^ 1]))
            reject(lambda: compare(bad, code, links, table, operands), f'body {n}')
    # Mutations within normalized fields must fail resolved-operand validation.
    for r in links:
        n = r['offset']
        old = struct.unpack_from('<i', body, n)[0]
        bad = mutate(target, START+n, struct.pack('<i', old+1))
        reject(lambda: compare(bad, code, links, table, operands), f'operand {n}')
    for n in range(len(table)):
        bad = mutate(target, target.fdes[START]['lsda']+n, bytes([table[n] ^ 1]))
        reject(lambda: compare(bad, code, links, table, operands), f'LSDA {n}')
    for address in [0x2c3ddf5, 0x2c3ddfd, 0x2c3de05, 0x2c3de0a]:
        bad = mutate(target, address, bytes([target.read(address, 1)[0] ^ 1]))
        reject(lambda: caller_check(bad), 'caller')
    for delta in [-1, 1]:
        bad = copy.copy(target)
        bad.fdes = {**target.fdes, START: {**target.fdes[START], 'end': END+delta}}
        reject(lambda: compare(bad, code, links, table, operands), 'FDE extent')
    # Retarget to a real but wrong executable FDE: structural resolution alone is insufficient.
    bad = mutate(target, START+95, struct.pack('<i', 0x44e0810-(START+95+4)))
    reject(lambda: compare(bad, code, links, table, operands), 'valid wrong callee')
    ins = instructions(target, START)
    starts = {i.address for i in ins}
    edges = []
    witnesses = []
    for i in ins:
        if i.mnemonic.startswith('j'):
            dest = int(i.op_str, 16)
            need(dest in starts, 'CFG edge outside instruction boundary')
            edges.append([hex(i.address), hex(dest)])
        if i.mnemonic.startswith('j') or i.mnemonic in ('call', 'ret', 'ud2') or (i.operands and i.operands[0].type == CS_OP_MEM):
            witnesses.append(record(i))
    source_paths = [PROBE / 'Cargo.toml', PROBE / 'Cargo.lock', PROBE / 'src/bin/l1map_operations_sweep27.rs',
        PACKETS / 'RE-001-node115-alt-l1map-insert/src/l1_map.rs', PACKETS / 'RE-001-node115-alt-l1map-ops/src/layouts.rs',
        PACKETS / 'RE-001-node115-alt-l1map-ops/rebuild.py', PACKETS / 'RE-001-node115-alt-l1map-rows/rebuild.py',
        PACKETS / 'RE-001-node115-alt-l1map-insert/rebuild.py', ROOT / 'tools/fde_extents.py', ROOT / 'tools/elf_index.py']
    report = dict(target_sha256=ops.insert.SHA, compiler=compiler, start=hex(START), end=hex(END),
        source_symbol=symbol, source_inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in source_paths},
        target_sha256_body=sha(body), source_sha256_body=sha(code), source_lsda=table.hex(),
        lsda_address=hex(target.fdes[START]['lsda']), fde=target.fdes[START],
        bytes=428, unmasked_bytes=376, relocation_bytes=52,
        raw_equal_bytes=sum(a == b for a,b in zip(body,code)),
        nonrelocation_differences=0, two_builds_equal=True,
        relocations=links, resolved_operands=operands, caller=caller,
        caller_fde=target.fdes[CALLER], instructions=len(ins), cfg_edges=edges, witnesses=witnesses,
        controls={'body':376,'relocation':13,'lsda':48,'caller':4,'extent':2,'valid_wrong_callee':1})
    path = HERE / 'observations.json'
    if sys.argv[1:] == ['--record']:
        path.write_text(json.dumps(report, indent=2)+'\n', encoding="utf-8")
    else:
        need(not sys.argv[1:], 'no arguments required (author-only --record)')
        need(report == json.loads(path.read_text(encoding="utf-8")), 'saved observation drift')
    print('PASS: 428-byte complete helper, 376 invariant bytes, 13 resolved relocation fields, 48-byte LSDA')
    print('PASS: two fresh source builds equal; 444 corruption/boundary controls; creation call buffers')
    print('Static comparison only; transitive callee bodies and full vault identity remain open.')


if __name__ == '__main__':
    main()
