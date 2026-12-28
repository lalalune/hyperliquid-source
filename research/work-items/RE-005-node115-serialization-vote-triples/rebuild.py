"""Offline node #115 tuple and signature decoder comparisons."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
WI = ROOT/'research/work-items'
rpc = runpy.run_path(str(WI/'RE-005-node115-serialization-rpc-response/rebuild.py'))
frame, check, compare = rpc['frame'], rpc['check'], rpc['compare']
TARGET = 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LIMBS = 0x5821540
ALT = 0x2e3c0f0
SIG = 0x542efe0
CASES = {
    SIG: ('9Signature', 482, [LIMBS, LIMBS], [(0x5820e50, 0x5820efc)]),
    0x542c290: ('5Timed', 617, [0x5821250, LIMBS, LIMBS], [(0x5820c70, 0x5820d1c)]),
    0x542bfd0: ('4Addr', 702, [0x581fec0, LIMBS, LIMBS],
                [(0x5ad0aa0, 0x5ad0b01), (0x4de6040, 0x4de604d)]),
}
HELPERS = {
    LIMBS: ('12bincode_forkAyj4_', 479),
    0x5821250: ('12bincode_forkyNt', 229),
    0x581fec0: ('7Address', 141),
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build(inline=False):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        extra = (HERE/'tuple.rs').read_text(encoding="utf-8")
        if inline:
            signature = 'impl<A: Decode, B: Decode, C: Decode> Decode for (A, B, C) {'
            extra = extra.replace(signature, signature+'\n    #[inline]')
        (out/'bincode_fork.rs').write_text(rpc['fork']()+'\n'+extra, encoding="utf-8")
        flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
                 '-Coverflow-checks=yes', '-Csymbol-mangling-version=v0']
        subprocess.run(flags+['--crate-type=rlib', '-Cembed-bitcode=yes', '-Ccodegen-units=1',
                              'bincode_fork.rs'], check=True, cwd=out)
        subprocess.run(flags+['--emit=obj', '--crate-name=node', '-Clto=thin', '-Ccodegen-units=16',
                              '--extern', 'bincode_fork=libbincode_fork.rlib', HERE/'readers.rs'],
                       check=True, cwd=out)
        return list(frame['collect_objs'](out))


def select(funcs, key):
    (obj, idx, symbol), = [f for f in funcs if key in f[2] and '6Decode6decode' in f[2]
                           and (key != '9Signature' or '4Addr' not in f[2])]
    return obj, idx, symbol


def measure(tgt, funcs):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def decode(start):
        f = tgt.fdes[start]
        check(tgt.table[start] == f['fde'], 'header')
        code = tgt.body(start, f['range'])
        ins = {i.address: i for i in md.disasm(code, start)}
        check(sum(i.size for i in ins.values()) == len(code), 'partial decode')
        return code, ins

    def callers(va, sites):
        refs = []
        for outer, site in sites:
            _, ins = decode(outer)
            i = ins[site]
            if i.mnemonic == 'lea':
                check(i.bytes[:3] == bytes.fromhex('488d15') and site+7+i.disp == va, 'callback')
            else:
                check(i.bytes[0] == 0xe8 and i.operands[0].imm == va, 'caller')
            refs.append(dict(start=hex(outer), site=hex(site), bytes=i.bytes.hex()))
        return refs

    rows, blob, helpers = [], b'', {}
    for va, (key, length, targets, sites) in CASES.items():
        obj, idx, name = select(funcs, key)
        b = obj.section(idx)
        t, ins = decode(va)
        check(len(b) == len(t) == length, 'extent')
        refs = [i for i in ins.values() if i.mnemonic == 'call' or any(
            op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP for op in i.operands)]
        rels = []
        for (off, kind, add, ref), dest, i in zip(obj.rel[idx], targets, refs, strict=True):
            sym, _, sec, _, _ = obj.syms[ref]
            sym = sym or obj.section_name(sec)
            check((kind, add) == (4, -4) and b[off-1:off+4] == bytes.fromhex('e800000000'),
                  'unlinked call')
            check(i.bytes[0] == 0xe8 and i.address+1 == va+off and i.operands[0].imm == dest,
                  'call binding')
            marker, size = HELPERS[dest]
            check(marker in sym and tgt.fdes[dest]['range'] == size, 'helper')
            (owner, j), = [(o, j) for o, j, n in funcs if n == sym.removeprefix('.text.')]
            source = owner.section(j)
            helpers[hex(dest)] = dict(source_size=len(source), target_size=size, symbol=sym,
                                       source_sha256=sha(source), target_sha256=sha(tgt.body(dest, size)))
            rels.append(dict(offset=off, type=kind, width=4, addend=add, symbol=sym, destination=hex(dest)))
        matches = [hex(a) for a, g in tgt.fdes.items() if g['range'] == length and
                   compare(b, tgt.body(a, length), rels)['relocation_qualified']]
        check(set(matches) == ({hex(va), hex(ALT)} if va == SIG else {hex(va)}), 'candidate set')
        f = tgt.fdes[va]
        rows.append(dict(start=hex(va), size=length, symbol=name, offset=len(blob),
                         fde=hex(f['fde']), cie_va=hex(f['cie']), matches=matches,
                         callers=callers(va, sites), source_sha256=sha(b), target_sha256=sha(t),
                         asm=[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip()
                              for i in ins.values()], relocations=rels,
                         **frame['extract_frame'](obj, idx), **compare(b, t, rels)))
        blob += b
    twin, ins = decode(ALT)
    calls = [i for i in ins.values() if i.mnemonic == 'call']
    check(tgt.fdes[0x2cd7d90]['range'] == 540 and 0x2cd7d90 != LIMBS, 'distinct limb target')
    check(len(calls) == 2 and all(i.operands[0].imm == 0x2cd7d90 for i in calls), 'twin calls')
    alternate = dict(start=hex(ALT), target_sha256=sha(twin), credit=False,
                     callers=callers(ALT, [(0x2ce1dc0, 0x2ce21cd), (0x2ce1dc0, 0x2ce225f)]),
                     calls={hex(i.address): hex(i.operands[0].imm) for i in calls},
                     limb_extent=tgt.fdes[0x2cd7d90]['range'])
    rec = dict(target=dict(path=TARGET, sha256=SHA), windows=len(rows), rows=rows,
               helpers=helpers, alternate=alternate)
    rec['unwind'] = frame['verify_records'](rec, tgt)
    return rec, blob


def controls(tgt, rec, blob):
    check(measure(tgt, build()) == (rec, blob), 'build drift')
    alt = build(True)
    for row in rec['rows']:
        key = CASES[int(row['start'], 16)][0]
        obj, idx, _ = select(alt, key)
        b = blob[row['offset']:row['offset']+row['size']]
        neg = obj.section(idx)
        check(neg != b, 'inline control')
        print('inline triple', key, len(neg), sha(neg))
        for pos in (0, len(b)-1, *(r['offset'] for r in row['relocations'])):
            bad = bytearray(b)
            bad[pos] ^= 1
            masked = compare(b, bytes(bad), row['relocations'])['relocation_qualified']
            check(masked == (pos not in (0, len(b)-1)), 'mask boundary')
            if masked:
                check(bad[pos:pos+4] != bytes(4), 'nonzero field undetected')
    print('two identical builds, six boundary flips and eight nonzero operands checked')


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
        key = f'node115-re005-vote-tuple-{a:x}'
        check(not any(w['target'] == 'node115' and w['id'] != key and
                      w['start'] < b and w['end'] > a for w in old), 'registry overlap')
        label = {SIG: 'signature triple', 0x542c290: 'timed signature', 0x542bfd0: 'address signature row'}[a]
        entries.append(dict(id=key, component='serialization', target='node115', start=a, end=b,
                            label=f"bincode_fork {label} ({a:#x})",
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
    (ROOT/'work').mkdir(exist_ok=True)
    data = (ROOT/TARGET).read_bytes()
    check(sha(data) == SHA, 'wrong node')
    print('RE-005 node #115', SHA, 'capstone', capstone.__version__)
    tgt = frame['Target'](data)
    rec, code = measure(tgt, build())
    for a, v in rec['helpers'].items():
        print('unmatched callee', a, 'source', v['source_size'], 'target', v['target_size'])
    for r in rec['rows']:
        print(r['start'], 'raw', r['raw_equal_bytes'], 'of', r['size'], 'candidates',
              r['matches'], 'non-reloc', r['equal_non_relocation_bytes'])
    print(rec['unwind'])
    if args.controls:
        controls(tgt, rec, code)
    if args.write:
        (HERE/'records.json').write_text(json.dumps(rec, indent=2) + '\n', encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(code)
    check(rec == json.loads((HERE/'records.json').read_text(encoding="utf-8")) and
          code == (HERE/'bodies.bin').read_bytes(), 'committed evidence differs')
    if args.register:
        register(rec, code)


if __name__ == '__main__':
    main()
