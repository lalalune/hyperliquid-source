"""RE-005 grouped record decoders. Only read the authenticated ELF as data."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare

frame = runpy.run_path(str(HERE.parent / 'RE-005-node115-serialization-unwind-wave2/verify.py'))
check = frame['check']
TARGET = 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FORK = HERE.parent / 'RE-005-node115-serialization-addr20-u64-decode/harness/bincode-fork/src/lib.rs'
FLAGS = ['--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes', '-Csymbol-mangling-version=v0']
# Each line specifies a distinct function, its expected calls (in code order)
# and at least one caller instruction in a known FDE.
CASES = {
    'RecordHash': (0x2e41660, [0x2cd7d20] + [0x2cd7ac0]*5 + [0x2cd7ca0],
                   [(0x2b6aea0, 0x2b6b394)]),
    'RecordOuter': (0x2e41ae0, [0x2cd7d20] + [0x2cd7ac0]*3 + [0x2e3c2e0],
                    [(0x2b6aea0, 0x2b6b0cf)]),
    'RecordQc': (0x5968d20, [0x5821250]*5 + [0x5821430, 0x4de6470],
                 [(0x4e05180, 0x4e051f6), (0x4fbb010, 0x4fbb1de),
                  (0x5968f10, 0x5968f50), (0x59d5ea0, 0x59d5fb7)]),
}
TOKENS = {
    0x2cd7d20: 'decode_u8_arrayKj14_', 0x2cd7ca0: 'decode_u8_arrayKj20_',
    0x5821430: 'decode_u8_arrayKj20_', 0x2cd7ac0: '2deyNt', 0x5821250: '2deyNt',
    0x2e3c2e0: 'RecordQc', 0x4de6470: '5Votes',
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compile_records(cgu=16):
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        dest = Path(tmp)
        def rustc(*args):
            subprocess.run(['rustc', '+1.95.0', *FLAGS, *args], cwd=dest, check=True)
        rustc('--crate-type=rlib', '--crate-name=bincode_fork', '-Cembed-bitcode=yes',
              '-o', 'libbincode_fork.rlib', FORK)
        rustc('--crate-type=bin', '--emit=obj', f'-Ccodegen-units={cgu}', '-Crelocation-model=pie',
              '--extern', 'bincode_fork=libbincode_fork.rlib', '--crate-name=node', HERE / 'records.rs')
        built = {}
        for obj, idx, symbol in frame['collect_objs'](dest):
            for name in CASES:
                if name not in symbol or '6Decode6decode' not in symbol:
                    continue
                check(name not in built, 'duplicate symbol')
                rels = []
                for offset, kind, addend, ref in sorted(obj.rel[idx]):
                    sym, _, section, _, _ = obj.syms[ref]
                    rels.append(dict(offset=offset, type=kind, addend=addend, width=4,
                                     symbol=sym or next(n for n,k,s,_,_ in obj.syms if k==2 and s==section)))
                built[name] = (obj.section(idx), symbol, rels, frame['extract_frame'](obj, idx))
        check(built.keys() == CASES.keys(), 'missing decoder')
        return built


def calls(code, va):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return {i.address: i.address + 5 + struct.unpack_from('<i', i.bytes, 1)[0]
            for i in decoder.disasm(code, va) if i.mnemonic == 'call' and i.bytes[0] == 0xe8}


def validate(body, target, va, rels, expected):
    sites = calls(target, va)
    check(len(rels) == len(sites) == len(expected), 'call count')
    for r, dest in zip(rels, expected):
        off = r['offset']
        check((r['type'], r['width'], r['addend']) == (4, 4, -4), 'PLT32 metadata')
        check(body[off-1:off+4] == b'\xe8\0\0\0\0', 'unlinked call')
        check(sites.get(va + off - 1) == dest and TOKENS[dest] in r['symbol'], 'call binding')
    metrics = compare(body, target, rels)
    check(metrics['relocation_qualified'], 'instruction mismatch')
    return metrics


def report(tgt, built):
    rows, blob = [], b''
    for name, (va, expected, callers) in CASES.items():
        body, symbol, rels, unwind = built[name]
        rels = [dict(r) for r in rels]
        size = len(body)
        fde = tgt.fdes[va]
        check(tgt.table[va] == fde['fde'] and size == fde['range'], 'FDE boundary')
        target = tgt.body(va, size)
        result = validate(body, target, va, rels, expected)
        for start, site in callers:
            check(calls(tgt.body(start, tgt.fdes[start]['range']), start).get(site) == va, 'xref')
        for r, dest in zip(rels, expected):
            r.update(target=hex(dest), target_size=tgt.fdes[dest]['range'])
        matches = [a for a, f in tgt.fdes.items() if f['range'] == size and
                   compare(body, tgt.body(a, size), rels)['relocation_qualified']]
        check(matches == [va], 'nonunique match')
        rows.append(dict(name=name, symbol=symbol, start=hex(va), size=size,
                         fde=hex(fde['fde']), cie_va=hex(fde['cie']), **unwind,
                         callers=[[hex(a), hex(b)] for a, b in callers],
                         offset=len(blob), source_sha256=sha(body), target_sha256=sha(target),
                         relocations=rels, matches=[hex(a) for a in matches], **result))
        blob += body
    rec = dict(target=dict(path=TARGET, sha256=SHA), windows=len(rows), rows=rows)
    rec['unwind'] = frame['verify_records'](rec, tgt)
    return rec, blob


def register(rec, blob):
    from vaults_registry_i3925 import upsert_windows, load
    path = str(HERE.relative_to(ROOT))
    evidence = path + '/records.json'
    source = path + '/bodies.bin'
    entries = []
    old = load()['windows']
    for i, row in enumerate(rec['rows']):
        a = int(row['start'], 16)
        b = a + row['size']
        key = f'node115-re005-grouped-{a:x}'
        check(not any(w['target'] == 'node115' and w['id'] != key and
                      w['start'] < b and w['end'] > a for w in old), 'registry overlap')
        entries.append(dict(id=key, component='serialization', target='node115', start=a, end=b,
                            label=f"bincode_fork grouped pair Decode, {row['name']} layout ({a:#x})",
                            source_kind='first-party clean-room rebuild',
                            boundary_basis='Complete #115 .eh_frame FDE, CIE and CFA verified, rustc 1.95.0 unlinked',
                            target_body_sha256=row['target_sha256'], evidence=evidence,
                            source=dict(path=source, encoding='binary', offset=row['offset'],
                                        length=row['size'], body_sha256=row['source_sha256']),
                            relocations=dict(path=evidence, pointer=['rows', i, 'relocations'])))
    print('replaced, added', upsert_windows(entries, 'research/byte-windows/fp-serialization.json',
                                           {source: sha(blob), evidence: sha((ROOT/evidence).read_bytes())}))


def main():
    parser = argparse.ArgumentParser()
    for flag in ('write', 'register', 'controls'):
        parser.add_argument('--' + flag, action='store_true')
    args = parser.parse_args()
    (ROOT / 'work').mkdir(exist_ok=True)
    data = (ROOT / TARGET).read_bytes()
    check(sha(data) == SHA, 'wrong node')
    print('RE-005 node #115', SHA, 'capstone', capstone.__version__)
    tgt = frame['Target'](data)
    built = compile_records()
    rec, blob = report(tgt, built)
    for row in rec['rows']:
        print(row['start'], row['name'], row['size'], 'raw', row['raw_equal_bytes'],
              'non-reloc equal', row['equal_non_relocation_bytes'], 'unique', row['matches'])
    print(rec['unwind'])
    if args.controls:
        check(built == compile_records(), 'non-deterministic build')
        neg = compile_records(1)
        for name, (va, expected, _) in CASES.items():
            body, _, rels, _ = built[name]
            target = tgt.body(va, len(body))
            other, _, nr, _ = neg[name]
            result = compare(other, target, nr) if len(other) == len(body) else None
            print(name, 'CGU1', len(other), 'non-relocation differences',
                  result['non_relocation_difference_offsets'] if result else 'extent mismatch')
            check(not result or not result['relocation_qualified'], 'CGU1 unexpectedly matched')
            for field in (0, rels[0]['offset'], len(body)-1):
                bad = bytearray(target)
                bad[field] ^= 1
                try:
                    validate(body, bytes(bad), va, rels, expected)
                except ValueError:
                    continue
                raise ValueError('accepted mutation')
        print('two builds identical, 9 target mutations rejected')
    if args.write:
        (HERE/'records.json').write_text(json.dumps(rec, indent=2) + '\n', encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(blob)
    check(rec == json.loads((HERE/'records.json').read_text(encoding="utf-8")) and
          blob == (HERE/'bodies.bin').read_bytes(), 'committed evidence differs')
    if args.register:
        register(rec, blob)


if __name__ == '__main__':
    main()
