"""RE-005 signed heartbeat. Static object, path, callee and unwind comparison."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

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
VA = 0x2706b60
_, SEQ, SITE = signed['PARENTS'][VA]
EDGES = [signed['ROLES'][role] for role in SEQ]


SCALAR = signed['SIGNED']
SPECS = signed['SPECS'] | {SCALAR: ('17varint_decode_i64', 357, [0x5fdc8c, 0x64e6c38, 0x64e6c40])}


def library():
    return signed['library']() + '\n' + (HERE/'signed.rs').read_text(encoding="utf-8")


def build(control=None):
    src = (HERE/'heartbeat.rs').read_text(encoding="utf-8")
    if control == 'endian':
        src = src.replace('std::hint::black_box(varint_decode_i64::<SliceReader> as *const ());', '')
    if control == 'limit':
        fork = library().replace('d.claim_bytes_read(8)?;\n        varint_decode_i64',
                                 'd.claim_bytes_read(4)?;\n        varint_decode_i64')
    else:
        fork = library()
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        path = Path(tmp)
        (path/'bincode_fork.rs').write_text(fork, encoding="utf-8")
        (path/'probe.rs').write_text(src, encoding="utf-8")
        flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
                 '-Coverflow-checks=yes', '-Csymbol-mangling-version=v0']
        subprocess.run(flags + ['--crate-type=rlib', '-Cembed-bitcode=yes',
                                '-Ccodegen-units=1', 'bincode_fork.rs'], check=True, cwd=path)
        subprocess.run(flags + ['--emit=obj', '--crate-name=node', '-Clto=thin',
                                '-Ccodegen-units=16', '-Adead_code', '--extern',
                                'bincode_fork=libbincode_fork.rlib', 'probe.rs'], check=True, cwd=path)
        funcs = list(frame['collect_objs'](path))
        (o, j, name), = [f for f in funcs if '7message' in f[2]]
        return funcs, o, j, name


def validate(b, target, rels):
    check(len(b) == len(target) == 1073, 'extent')
    for r, addr in zip(rels, EDGES, strict=True):
        off = r['offset']
        check((r['type'], r['addend'], r['width']) == (4, -4, 4) and
              SPECS[addr][0] in r['symbol'], 'role')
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
        _, n, nested = SPECS[dest]
        if dest == SCALAR:
            # Compare the full separate upstream build. Never mask an extent mismatch.
            check((h['source_size'], h['target_size']) == (359, n), 'signed scalar sizes')
            upstream = WI/'RE-005-node115-serialization-upstream-seq-varint'
            ref, = [v for v in json.loads((upstream/'records.json').read_bytes())['records']
                    if v['start'] == SCALAR]
            off = ref['source_offset']
            other = (upstream/'bodies.bin').read_bytes()[off:off+n]
            elf = t.body(dest, n)
            refs = ref['relocations']
            check(ref['end'] == dest+n and sha(other) == ref['source_body_sha256'] and
                  ref['target_body_sha256'] == sha(elf) and
                  signed['destinations'](dest, elf, refs) == nested, 'upstream scalar')
            h['upstream'] = compare(other, elf, refs)
            check(h['upstream']['relocation_qualified'], 'upstream scalar comparison')
            helpers[hex(dest)] = h
            continue
        if dest == signed['OPTION']:
            (ob, k), = [(ob, k) for ob, k, sym in funcs if sym == r['symbol'].removeprefix('.text.')]
            for (_, _, _, ref), (addr, literal) in zip(ob.rel[k][1:], signed['LITERALS'].items(), strict=True):
                _, _, sec, off, size = ob.syms[ref]
                value = ob.section(sec)[off:off+size] if size else ob.section(sec)
                with (ROOT/TARGET).open("rb") as stream:
                    pos, = ELFFile(stream).address_offsets(addr, len(literal))
                    stream.seek(pos)
                    check(value == literal == stream.read(len(literal)), 'option data')
            h['literals'] = {hex(a): v.hex() for a, v in signed['LITERALS'].items()}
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
    check(rec["target_paths"] == rec["source_paths"] and len(rec["source_paths"]) == 11, "paths")
    rec['unwind'] = frame['verify_records'](rec, t)
    return rec, b


def controls(t, rec, body):
    check(measure(t, build()) == (rec, body), 'build drift')
    row = rec['rows'][0]
    rels = row['relocations']
    target = t.body(VA, len(body))
    _, o, j, _ = build('endian')
    check(len(o.section(j)) == 1071, 'endian specialization')
    print('without signed reader address root', len(o.section(j)))
    _, o, j, _ = build('limit')
    wrong = o.section(j)
    alt_rels = list(bundle['relocations'](o, j))
    check(len(wrong) == len(target) and [r['symbol'] for r in alt_rels] ==
          [r['symbol'] for r in rels], 'limit control calls')
    alt = compare(wrong, target, alt_rels)
    check(not alt['relocation_qualified'], 'limit control')
    print('four-byte charge rejected at', alt['non_relocation_difference_offsets'])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    try:
        signed['paths']({i.address: i for i in md.disasm(wrong, 0)}, SEQ)
    except ValueError as exc:
        print('meter path rejected:', exc)
    else:
        raise AssertionError('wrong meter path')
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
    print('two builds identical, 1073 bit flips, truncation and two unwind mutations rejected')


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
        key = f'node115-re005-signed-heartbeat-{a:x}'
        check(not any(w['target'] == 'node115' and w['id'] != key and
                      w['start'] < b and w['end'] > a for w in old), 'registry overlap')
        label = 'signed heartbeat Msg payload Decode'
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
