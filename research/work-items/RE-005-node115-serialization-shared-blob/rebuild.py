"""Offline RE-005 #115 shared blob decoder."""
import argparse
import json
from pathlib import Path
import runpy
import os
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / 'RE-005-node115-serialization-paired-maps'
prior = runpy.run_path(str(PREV / 'rebuild.py'))
qc, tc, base, frame = (prior[k] for k in ('qc', 'tc', 'base', 'frame'))
compare, check, sha, extract = (prior[k] for k in ('compare', 'check', 'sha', 'extract'))
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

SHARED, BLOB, BYTE, WORD = 0x4e05f10, 0x5824b60, 0x5b56950, 0x5821250
GOT = {0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64df4a0: 0x635de30,
       0x64df498: 0x141e264, 0x64df598: 0x6355900}
EDGES = {
    SHARED: [(2, '4byte', BYTE), (4, '5blobs4blob', BLOB), (9, '_rjem_malloc', 0x64df480),
             (9, 'handle_alloc_error', 0x64df490), prior['FREE'], prior['RESUME']],
    BLOB: [(4, '2deyNt', WORD), (9, 'handle_error', 0x64df498),
           (9, '_rjem_calloc', 0x64df598), (9, 'memcpy', 0x64df508)],
    BYTE: [],
}
ATTACH = HERE.parent / 'RE-008-node115-consensus-attachment-reader/attach.rs'
LOCK = HERE.parent / 'RE-002-node115-collections-monomorph-census/harness'
TRIPLE = 'x86_64-unknown-linux-gnu'


def allocator(cache):
    check(sha((LOCK / 'Cargo.lock').read_bytes()) ==
          '2668022de517e8a2aa780f7bdea66385b4cdfd107ec109811698ff67655598ee', 'lockfile')
    subprocess.run(['cargo', '+1.95.0', 'build', '--manifest-path', LOCK / 'Cargo.toml',
                    '-p', 'tikv-jemallocator', '--release', '--target', TRIPLE,
                    '--offline', '--locked', '-j', '3'], check=True, cwd=ROOT,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(cache), RUSTFLAGS='-C save-temps'))
    deps = cache / TRIPLE / 'release/deps'
    lib, = deps.glob('libtikv_jemallocator-*.rlib')
    return lib


def build(lib, cgu=2):
    check(sha(ATTACH.read_bytes()) ==
          '2084794e58f2f444e7c3355cc9ba1eb2c4fa947b5ea79ad972ac336b59988996', 'blob input')
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as directory:
        tmp = Path(directory)
        src = ATTACH.read_text(encoding="utf-8").split('#[repr(C)]')[0] + (HERE / 'shared.rs').read_text(encoding="utf-8")
        (tmp / 'shared.rs').write_text(src, encoding="utf-8")
        cmd = ['rustc', '+1.95.0', *base['FLAGS']]
        subprocess.run(cmd + ['--crate-name=bincode_fork', '--crate-type=rlib',
                              '-Cembed-bitcode=yes', base['FORK']], cwd=tmp, check=True)
        subprocess.run(cmd + ['--crate-name=node', '--crate-type=bin', '--emit=obj',
                              '-Crelocation-model=pie', '-Clto=thin', '-Cno-vectorize-slp',
                              f'-Ccodegen-units={cgu}', '-Zmir-opt-level=1',
                              '--extern', 'bincode_fork=libbincode_fork.rlib',
                              '--extern', f'tikv_jemallocator={lib}', f'-Ldependency={lib.parent}',
                              'shared.rs'], cwd=tmp, check=True,
                       env=dict(os.environ, RUSTC_BOOTSTRAP='node'))
        funcs = frame['collect_objs'](tmp)
        return {SHARED: extract(funcs, '6shared'), BYTE: extract(funcs, '4byte'),
                BLOB: extract(funcs, '5blobs4blob'), WORD: local_word(funcs)}


def local_word(funcs):
    # The extent mismatch includes anonymous data references.
    (obj, idx, name), = [f for f in funcs if '2deyNt' in f[2] and '6Decode6decode' in f[2]]
    refs = []
    for off, kind, addend, ref in sorted(obj.rel.get(idx, [])):
        symbol, _, sec, _, _ = obj.syms[ref]
        refs.append(dict(offset=off, type=kind, addend=addend, symbol=symbol or f'section {sec}'))
    return obj.section(idx), name, refs, None


def validate(va, body, target, rels):
    for r, (kind, token, dest) in zip(rels, EDGES[va], strict=True):
        i = r['offset']
        op = {2: b'\x48\x8d\x15', 4: b'\xe8', 9: b'\xff\x15'}[kind]
        check((r['type'], r['width'], r['addend']) == (kind, 4, -4) and token in r['symbol'], token)
        check(body[i-len(op):i+4] == op + bytes(4), 'unlinked instruction')
        check(va + i + 4 + struct.unpack_from('<i', target, i)[0] == dest, 'destination')
    metrics = compare(body, target, rels)
    check(metrics['relocation_qualified'], 'unmasked mismatch')
    return metrics


def report(t, built):
    qc['slots'](t)  # includes _Unwind_Resume JUMP_SLOT and symbol
    section = t.secs['.rela.dyn']
    dyn = {a: (typ, dest) for a, typ, dest in struct.iter_unpack(
        '<QQq', t.data[section['offset']:section['offset'] + section['size']]) if a in GOT or a == 0x64df508}
    for slot, destination in GOT.items():
        check(dyn[slot] == (8, destination), 'GOT resolution')
    check(dyn[0x64df508] == ((7 << 32) | 6, 0), 'GLOB_DAT')
    name = struct.unpack_from('<I', t.data, t.secs['.dynsym']['offset'] + 7 * 24)[0]
    check(t.data[t.secs['.dynstr']['offset'] + name:].startswith(b'memcpy\0'), 'memcpy')

    caller = 0x5b56660
    body = t.body(caller, t.fdes[caller]['range'])
    md = base['capstone']
    ins = {i.address: i for i in md.Cs(md.CS_ARCH_X86, md.CS_MODE_64).disasm(body, caller)}
    lea = ins[0x5b56853]
    check(lea.bytes[:3] == bytes.fromhex('488d15') and
          lea.address + 7 + struct.unpack_from('<i', lea.bytes, 3)[0] == SHARED, 'row callback')
    check(ins[0x5b5685a].op_str.startswith('rdi,') and ins[0x5b56862].op_str == 'rsi, r15'
          and base['calls'](body, caller)[0x5b56865] == 0x5824c60, 'vector consumer')
    vector = t.body(0x5824c60, t.fdes[0x5824c60]['range'])
    decoder = md.Cs(md.CS_ARCH_X86, md.CS_MODE_64)
    decoder.detail = True
    instructions = {i.address: i for i in decoder.disasm(vector, 0x5824c60)}
    save, dispatch = instructions[0x5824c6e], instructions[0x5824d6a]
    check(save.mnemonic == 'mov' and save.op_str == 'r14, rdx' and
          dispatch.mnemonic == 'call' and dispatch.op_str == 'r14', 'callback dispatch')
    for pc, op in instructions.items():
        if save.address < pc < dispatch.address:
            check(not set(op.regs_access()[1]).intersection(
                {md.x86.X86_REG_R14, md.x86.X86_REG_R14D, md.x86.X86_REG_R14W,
                 md.x86.X86_REG_R14B}), 'callback clobber')
    for parent, index, child in [(SHARED, 0, BYTE), (SHARED, 1, BLOB), (BLOB, 0, WORD)]:
        check(built[parent][2][index]['symbol'] == built[child][1], 'compiled callee')
    rows, blob = [], bytearray()
    for va, edges in EDGES.items():
        body, sym, rels, unwind = built[va]
        target = t.body(va, t.fdes[va]['range'])
        check(len(body) == len(target) and t.table[va] == t.fdes[va]['fde'], 'extent')
        metrics = validate(va, body, target, rels)
        for _, token, dest in edges:
            check(token in ('_Unwind_Resume', 'memcpy') or GOT.get(dest, dest) in t.fdes, 'callee')
        matches = sorted(hex(a) for a, f in t.fdes.items() if f['range'] == len(body) and
                         compare(body, t.body(a, len(body)), rels)['relocation_qualified'])
        rows.append(dict(start=hex(va), size=len(body), fde=hex(t.table[va]), symbol=sym, **unwind,
                         source_sha256=sha(body), target_sha256=sha(target), matches=matches,
                         offset=len(blob), **metrics, relocations=[
                             dict(r, destination=hex(a)) for r, (_, _, a) in zip(rels, edges)]))
        blob.extend(body)

    scalar = built[WORD][0]
    original = t.body(WORD, t.fdes[WORD]['range'])
    check(len(scalar) != len(original), 'review local u64')
    placed = HERE.parent / 'RE-005-node115-bincode-fork-cross-cgu-reloc-placements/linked-code.bin'
    prior_word = placed.read_bytes()[1554:1783]
    check(sha(prior_word) == '12341e48e3f53f92ed9caa50ddc8c09b3716795758360fd10e6a869eccd150a2'
          and prior_word == original, 'separate placed u64')
    check(rows[0]['matches'] == [hex(SHARED)] and rows[1]['matches'] == [hex(BLOB)],
          'unexpected twin')
    rec = dict(target=dict(path=base['TARGET'], sha256=SHA), windows=len(rows), rows=rows,
               caller=['0x5b56660', '0x5b56853', '0x5b56865', '0x5824c60'],
               dispatch=['0x5824c6e', '0x5824d6a'], separate_placed_u64_sha256=sha(prior_word),
               got={hex(a): hex(b) for a, b in GOT.items()} | {'0x64df508': 'memcpy'},
               unmatched_u64=dict(start=hex(WORD), target_size=len(original),
                                  source_size=len(scalar), source_hex=scalar.hex(),
                                  target_sha256=sha(original), relocations=built[WORD][2]))
    rec['unwind'] = frame['verify_records'](rec, t)
    return rec, bytes(blob)


def register(rec, blob):
    from vaults_registry_i3925 import upsert_windows, load
    path = str(HERE.relative_to(ROOT))
    evidence, source = path + '/records.json', path + '/bodies.bin'
    entries = []
    occupied = load()['windows']
    for index, label in enumerate(['shared byte vector Decode']):
        row = rec['rows'][index]
        va = int(row['start'], 16)
        key = f'node115-re005-shared-blob-{va:x}'
        end = va + row['size']
        check(not any(w['target'] == 'node115' and w['id'] != key and w['start'] < end and
                      w['end'] > va for w in occupied), 'overlapping window')
        entries.append(dict(
            id=key, component='serialization', target='node115', start=va, end=end,
            toolchain_condition='ThinLTO probe, 2 CGUs, MIR opt 1, SLP disabled',
            label=f'bincode_fork {label} ({va:#x})',
            source_kind='first-party clean-room rebuild',
            boundary_basis='Complete #115 FDE with matching CFA and LSDA, rustc 1.95.0 unlinked',
            target_body_sha256=row['target_sha256'], evidence=evidence,
            source=dict(path=source, encoding='binary', offset=row['offset'], length=row['size'],
                        body_sha256=row['source_sha256']),
            relocations=dict(path=evidence, pointer=['rows', index, 'relocations'])))
    print(upsert_windows(entries, 'research/byte-windows/fp-serialization.json',
                         {source: sha(blob), evidence: sha((ROOT/evidence).read_bytes())}))


def main():
    parser = argparse.ArgumentParser()
    for flag in ('write', 'register', 'controls'):
        parser.add_argument('--' + flag, action='store_true')
    parser.add_argument('--cache', type=Path, default=ROOT / 'work/re005-shared-blob')
    args = parser.parse_args()
    (ROOT/'work').mkdir(exist_ok=True)
    data = (ROOT/base['TARGET']).read_bytes()
    check(sha(data) == SHA, 'target digest')
    print('RE-005 #115', SHA)
    t = frame['Target'](data)
    lib = allocator(args.cache.resolve())
    built = build(lib)
    rec, blob = report(t, built)
    for row in rec['rows']:
        print(row['start'], row['size'], 'raw', row['raw_equal_bytes'], 'non-reloc',
              row['equal_non_relocation_bytes'], 'candidates', len(row['matches']))
    print(rec['unwind'])
    print('local u64', len(built[WORD][0]), 'target', t.fdes[WORD]['range'])
    if args.controls:
        check(build(lib) == built, 'second build')
        alt = build(lib, 3)[BLOB]
        neg = compare(alt[0], t.body(BLOB, 249), alt[2])
        check(not neg['relocation_qualified'], 'three-CGU control')
        print('three CGUs, blob differing outside RELAs', len(neg['non_relocation_difference_offsets']))
        rejected = 0
        for va in EDGES:
            body, _, rels, _ = built[va]
            for off in [0, len(body)-1] + [r['offset'] for r in rels]:
                bad = bytearray(t.body(va, len(body)))
                bad[off] ^= 1
                try:
                    validate(va, body, bad, rels)
                except ValueError:
                    rejected += 1
                    continue
                raise ValueError('accepted corruption')
        print('unwind corruptions rejected', frame['run_controls'](rec, t))
        print('two builds identical,', rejected, 'corruptions rejected')
    if args.write:
        (HERE/'records.json').write_text(json.dumps(rec, indent=2) + '\n', encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(blob)
    check(rec == json.loads((HERE/'records.json').read_text(encoding="utf-8")) and
          blob == (HERE/'bodies.bin').read_bytes(), 'committed outputs differ')
    if args.register:
        register(rec, blob)


if __name__ == '__main__':
    main()
