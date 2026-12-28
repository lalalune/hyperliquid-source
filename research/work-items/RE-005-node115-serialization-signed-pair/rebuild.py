"""RE-005 signed pair. Static object, path, callee and unwind comparison."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
WI = HERE.parent
ROOT = WI.parents[1]
SIGNED = WI/'RE-005-node115-serialization-signed-rows'
sys.path.insert(0, str(SIGNED))
signed = runpy.run_path(str(SIGNED/'rebuild.py'))
sys.path.pop(0)
bundle = signed['bundle']
frame, compare, check, sha, TARGET, SHA, rpc, section = (bundle[k] for k in
    ('frame', 'compare', 'check', 'sha', 'TARGET', 'SHA', 'rpc', 'section'))
VA = 0x2706fa0
_, SEQ, SITE = signed['PARENTS'][VA]
EDGES = [signed['ROLES'][role] for role in SEQ]


def build(control=None):
    src = (HERE/'pair.rs').read_text(encoding="utf-8")
    if control == 'order':
        src = src.replace('AddressKey, AddressKey, u32, u64', 'AddressKey, AddressKey, u64, u32')
    elif control == 'inline':
        src = src.replace('impl Decode for BlockSignature {', 'impl Decode for BlockSignature { #[inline]')
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        funcs = signed['compile_rows'](Path(tmp), src)
        (o, j, name), = [f for f in funcs if '4pair' in f[2]]
        return funcs, o, j, name


def validate(b, target, rels):
    check(len(b) == len(target) == 1086, 'extent')
    for r, addr in zip(rels, EDGES, strict=True):
        off = r['offset']
        check((r['type'], r['addend'], r['width']) == (4, -4, 4) and
              signed['SPECS'][addr][0] in r['symbol'], 'role')
        check(b[off-1:off+4] == bytes.fromhex('e800000000'), 'call field')
    check(signed['destinations'](VA, target, rels) == EDGES, 'bindings')
    return signed['require_body'](b, target, rels)


def measure(t, built):
    funcs, obj, idx, name = built
    b = obj.section(idx)
    f = t.fdes[VA]
    check(t.table[VA] == f['fde'] and f['range'] == len(b), 'FDE')
    target = t.body(VA, len(b))
    rels = list(bundle['relocations'](obj, idx))
    metrics = validate(b, target, rels)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def decode(start, data):
        ins = {i.address: i for i in md.disasm(data, start)}
        check(sum(i.size for i in ins.values()) == len(data), 'instruction coverage')
        return ins

    parent = 0x2b6aea0
    caller = decode(parent, t.body(parent, t.fdes[parent]['range']))[SITE]
    check(caller.bytes[0] == 0xe8 and caller.operands[0].imm == VA, 'caller')
    ins, local = decode(VA, target), decode(0, b)
    helpers = {}
    for role, r, dest in zip(SEQ, rels, EDGES, strict=True):
        pos = r['offset']-1
        check(ins[VA+pos].operands[0].imm == dest and local[pos].mnemonic == 'call', 'site')
        r.update(role=role, destination=hex(dest))
        h = bundle['helper'](t, funcs, r['symbol'], dest)
        _, n, nested = signed['SPECS'][dest]
        check(h['source_size'] == h['target_size'] == n and
              [int(x['destination'], 16) for x in h['relocations']] == nested, 'nested')
        check(helpers.setdefault(hex(dest), h) == h, 'address alias')
    matches = [hex(a) for a, g in t.fdes.items() if g['range'] == len(b) and
               compare(b, t.body(a, len(b)), rels)['relocation_qualified']]
    check(matches == [hex(VA)], 'twin')
    row = dict(start=hex(VA), size=len(b), offset=0, symbol=name, matches=matches,
               source_sha256=sha(b), target_sha256=sha(target), relocations=rels,
               fde=hex(f['fde']), cie_va=hex(f['cie']), asm=signed['listing'](ins),
               **frame['extract_frame'](obj, idx), **metrics)
    rec = dict(target=dict(path=TARGET, sha256=SHA), windows=1, rows=[row], helpers=helpers,
               caller={hex(SITE): caller.bytes.hex()}, stores=signed['STORES'][SEQ],
               target_paths=signed['paths'](ins, SEQ), source_paths=signed['paths'](local, SEQ))
    check(rec["target_paths"] == rec["source_paths"] and len(rec["source_paths"]) == 6, "paths")
    rec['unwind'] = frame['verify_records'](rec, t)
    return rec, b


def controls(t, rec, body):
    check(measure(t, build()) == (rec, body), 'build drift')
    row = rec['rows'][0]
    rels = row['relocations']
    target = t.body(VA, len(body))
    _, o, j, _ = build('inline')
    alt = compare(o.section(j), target, list(bundle['relocations'](o, j)))
    check(not alt['relocation_qualified'], 'inline control')
    print('inline signature outside-field differences', len(alt['non_relocation_difference_offsets']))
    _, o, j, _ = build('order')
    names = [x['symbol'] for x in bundle['relocations'](o, j)]
    check(all(signed['SPECS'][a][0] in sym for a, sym in
              zip(EDGES[:3]+EDGES[3:][::-1], names, strict=True)), 'order control')
    print('swapping the integer fields reverses the last two calls')
    for pos in range(len(body)+1):
        corrupt = bytearray(target)
        if pos == len(body):
            corrupt.pop()
        else:
            corrupt[pos] ^= 1
        try:
            validate(body, bytes(corrupt), rels)
        except ValueError:
            continue
        raise AssertionError('accepted changed code')
    for key in ('cie', 'program'):
        bad = dict(row)
        data = bytearray.fromhex(row[key])
        data[0] ^= 1
        bad[key] = data.hex()
        try:
            frame['verify_records'](dict(rec, rows=[bad]), t)
        except ValueError:
            continue
        raise AssertionError('accepted '+key)
    print('two builds identical, 1086 bit flips, truncation and two unwind mutations rejected')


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
        key = f'node115-re005-signed-pair-{a:x}'
        check(not any(w['target'] == 'node115' and w['id'] != key and
                      w['start'] < b and w['end'] > a for w in old), 'registry overlap')
        label = 'signed two-address Msg payload Decode'
        entries.append(dict(id=key, component='serialization', target='node115', start=a, end=b,
                            label=f"bincode_fork {label} ({a:#x})",
                            source_kind='first-party clean-room rebuild',
                            toolchain_condition='ThinLTO 16 CGUs, separate signature module',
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
    (ROOT/'work').mkdir(exist_ok=True)
    data = (ROOT/TARGET).read_bytes()
    check(sha(data) == SHA, 'wrong node')
    print('RE-005 node #115', SHA, 'capstone', capstone.__version__)
    tgt = frame['Target'](data)
    rec, code = measure(tgt, build())
    for a, v in rec['helpers'].items():
        print('callee', a, 'source', v['source_size'], 'target', v['target_size'],
              'raw', v.get('raw_equal_bytes'), 'outside', v.get('equal_non_relocation_bytes'))
    for r in rec['rows']:
        print(r['start'], 'raw', r['raw_equal_bytes'], 'of', r['size'], 'unique',
              r['matches'], 'non-reloc', r['equal_non_relocation_bytes'])
    print(rec['unwind'])
    if args.controls:
        controls(tgt, rec, code)
    if args.write:
        (HERE/'records.json').write_text(json.dumps(rec, indent=2) + '\n', encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(code)
    check(json.loads(json.dumps(rec)) == json.loads((HERE/'records.json').read_text(encoding="utf-8")) and
          code == (HERE/'bodies.bin').read_bytes(), 'committed evidence differs')
    if args.register:
        register(rec, code)


if __name__ == '__main__':
    main()
