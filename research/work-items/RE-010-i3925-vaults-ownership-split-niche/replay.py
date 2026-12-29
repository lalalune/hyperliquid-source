#!/usr/bin/env python3
"""MIT. Fresh offline Rust build and complete lower creation helper comparison.
Only source is compiled; neither captured nor newly built executables are run.
"""
import copy
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_MEM

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKETS = HERE.parent
PROBE = HERE
START, END, CALLER = 0x1caf870, 0x1cb0885, 0x26de670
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
    rows = ins[at-6:at+1]
    need([i.address for i in rows] == [0x26de6b7, 0x26de6bb, 0x26de6c0, 0x26de6c5, 0x26de6c8, 0x26de6cb, 0x26de6ce], 'caller coordinates')
    need([(i.mnemonic, i.op_str) for i in rows[:-1]] == [
        ('lea', 'r9, [r14 + 0x34]'), ('lea', 'rdi, [rsp + 0x40]'),
        ('lea', 'rsi, [rsp + 0x20]'), ('mov', 'rdx, rsp'),
        ('mov', 'rcx, r15'), ('mov', 'r8, r14')], 'caller buffers')
    return [record(i) for i in rows]


def compare(target, code, links, table, expected=None):
    need(target.fdes[START]['end'] == END, 'exact FDE extent')
    body, operands = ops.compare(target, START, code, links, table)
    if expected is not None:
        need(operands == expected, 'resolved operand identity')
    return body, operands


def mutate(target, address, replacement):
    out = copy.copy(target)
    # Overlay only the requested virtual bytes; target.body and constant/LSDA
    # readers all use read(). The original 106 MB image stays immutable.
    def read(at, size):
        data = bytearray(target.read(at, size))
        lo, hi = max(at, address), min(at+size, address+len(replacement))
        if lo < hi:
            data[lo-at:hi-at] = replacement[lo-address:hi-address]
        return bytes(data)
    out.read = read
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
               '--offline', '--locked', '--release', '--jobs', '2', '--bin', 'split']
    with log.open('w') as stream:
        subprocess.run(command, cwd=ROOT, env=env, stdout=stream, stderr=subprocess.STDOUT, check=True)
    found = ops.functions(directory)
    selected = [name for name, item in found.items()
                if 'insert_recursing' in name and len(item[0]) == END-START]
    need(len(selected) == 1, 'unique complete source split body')
    selected = selected[0]
    return selected, ops.describe(found[selected])


def main():
    target = ops.insert.Target()
    need(target.fdes[START]['end'] == END, 'FDE boundary')
    compiler = subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
    need(compiler.startswith('rustc 1.95.0 '), 'compiler')
    (ROOT / 'work').mkdir(exist_ok=True)
    # Distinct fresh build roots; Cargo is offline and at most two jobs run.
    with tempfile.TemporaryDirectory(prefix='vault-split-niche-', dir=ROOT / 'work') as scratch:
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
    need(len(body) == 4117 and len(masked) == 296 and len(table) == 132, 'comparison denominator')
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
    for address in [0x26de6ba, 0x26de6bf, 0x26de6c4, 0x26de6c7, 0x26de6ca, 0x26de6cd, 0x26de6cf]:
        bad = mutate(target, address, bytes([target.read(address, 1)[0] ^ 1]))
        reject(lambda: caller_check(bad), 'caller')
    for delta in [-1, 1]:
        bad = copy.copy(target)
        bad.fdes = {**target.fdes, START: {**target.fdes[START], 'end': END+delta}}
        reject(lambda: compare(bad, code, links, table, operands), 'FDE extent')
    # Retarget to a real but wrong executable FDE: structural resolution alone is insufficient.
    direct = next(r['offset'] for r in links if 'drop' in r['symbol'])
    bad = mutate(target, START+direct, struct.pack('<i', 0x44e0810-(START+direct+4)))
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
        if i.address in {0x1caf87a, 0x1caf897, 0x1caf89f, 0x1caf8a7, 0x1caf8b0, 0x1caf8b8, 0x1caf8d4, 0x1caf948, 0x1cafa1c, 0x1cafa34, 0x1cafa46, 0x1cafa49, 0x1cafa4d, 0x1cb0660, 0x1cb0668, 0x1cb0671, 0x1cb0675, 0x1cb0686}:
            witnesses.append(record(i))
    source_paths = [PROBE / 'Cargo.toml', PROBE / 'Cargo.lock', PROBE / 'src/bin/split.rs',
        PACKETS / 'RE-001-node115-alt-l1map-insert/src/l1_map.rs', PACKETS / 'RE-001-node115-alt-l1map-ops/src/layouts.rs',
        PACKETS / 'RE-001-node115-alt-l1map-ops/rebuild.py', PACKETS / 'RE-001-node115-alt-l1map-rows/rebuild.py',
        PACKETS / 'RE-001-node115-alt-l1map-insert/rebuild.py', ROOT / 'tools/fde_extents.py', ROOT / 'tools/elf_index.py']
    report = dict(target_sha256=ops.insert.SHA, compiler=compiler, start=hex(START), end=hex(END),
        source_symbol=symbol, source_inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in source_paths},
        target_sha256_body=sha(body), source_sha256_body=sha(code), source_lsda=table.hex(),
        lsda_address=hex(target.fdes[START]['lsda']), fde=target.fdes[START],
        bytes=4117, unmasked_bytes=3821, relocation_bytes=296,
        raw_equal_bytes=sum(a == b for a,b in zip(body,code)),
        nonrelocation_differences=0, two_builds_equal=True,
        relocations=links, resolved_operands=operands, caller=caller,
        caller_fde=target.fdes[CALLER], instructions=len(ins), cfg_edges=edges, witnesses=witnesses,
        controls={'body':3821,'relocation':74,'lsda':132,'caller':7,'extent':2,'valid_wrong_callee':1})
    path = HERE / 'observations.json'
    if sys.argv[1:] == ['--record']:
        path.write_text(json.dumps(report, indent=2)+'\n', encoding="utf-8")
    else:
        need(not sys.argv[1:], 'no arguments required (author-only --record)')
        # Cargo can change the local crate disambiguator after relocating a checkout.
        # Only the source symbol's spelling is canonicalized, never target bytes,
        # operand destinations, constants, source hashes or compiler identity.
        stable = lambda obj: re.sub(r'Cs[0-9A-Za-z]+_(?=5split)', '', json.dumps(obj, sort_keys=True))
        need(stable(report) == stable(json.loads(path.read_text(encoding="utf-8"))), 'saved observation drift')
    print('PASS: 4117-byte complete split helper, 3821 invariant bytes, 74 resolved relocation fields, 132-byte LSDA')
    print('PASS: two fresh source builds equal; 4037 corruption/boundary controls; creation insertion call buffers')
    print('Static comparison only; transitive callee bodies and full vault identity remain open.')


if __name__ == '__main__':
    main()
