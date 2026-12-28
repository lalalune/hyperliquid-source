"""Static #115 greeting signature, including the two distinct integer paths."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
rpc = runpy.run_path(str(HERE.parent/'RE-005-node115-serialization-rpc-response/rebuild.py'))
frame, check, compare = rpc['frame'], rpc['check'], rpc['compare']
TARGET = 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SIG, GROUP, WORD, SLOW, INVALID = 0x2e3c0f0, 0x2cd7d90, 0x2cd7ac0, 0x58225c0, 0x5822700
ALT = 0x542efe0
# Ordered ELF references, including GOT slot VAs before dynamic relocation.
SPECS = {
    SIG: ('17GreetingSignature', 482, [GROUP, GROUP]),
    GROUP: ('12bincode_forkAyj4_', 540, [WORD]*4 + [0x644f218, 0x64df830, 0x644f3a0, 0x64df848]),
    WORD: ('12bincode_forkyNt', 229, [0x60be8c, 0x64e6c38, 0x64e6c40, 0x64e6c40]),
    SLOW: ('varint_decode_u64_slow', 316, [0x935c24, 0x64e7f78, 0x64e7f78]),
    INVALID: ('invalid_varint_discriminant', 14, []),
}
GOT = {0x64df830: 0x1680c10, 0x64df848: 0x1681e40, 0x64e6c38: SLOW,
       0x64e6c40: INVALID, 0x64e7f78: INVALID}
LOCS = {0x644f218: (0x437b43, 'z_forks/bincode-fork/src/de/impls.rs', 499, 20),
        0x644f3a0: (0x434850, 'z_forks/bincode-fork/src/de/decoder.rs', 93, 13)}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build(negative=False):
    fork = rpc['fork']()
    decl = '    fn unclaim_bytes_read(&mut self, n: usize)'
    fork = fork.replace(decl+';', '    fn refund_first(&mut self, n: usize);\n'+decl+';')
    fork = fork.replace(decl+' {', '''    fn refund_first(&mut self, n: usize) {
        if let Some(_) = self.config.limit() {
            self.bytes_read -= n;
        }
    }
    #[inline]
''' + decl+' {')
    code = (HERE/'array.rs').read_text(encoding="utf-8")
    if negative:
        code = code[:code.index('pub fn scalar')]
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        (out/'bincode_fork.rs').write_text(fork+'\n'+code, encoding="utf-8")
        flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
                 '-Coverflow-checks=yes', '-Csymbol-mangling-version=v0']
        subprocess.run(flags+['--crate-type=rlib', '-Cembed-bitcode=yes', '-Ccodegen-units=1',
                              'bincode_fork.rs'], cwd=out, check=True)
        subprocess.run(flags+['--emit=obj', '--crate-name=node', '-Clto=thin', '-Ccodegen-units=16',
                              '--extern', 'bincode_fork=libbincode_fork.rlib', HERE/'greeting.rs'],
                       cwd=out, check=True)
        lib = 'libbincode_fork.rlib'
        member, = [n for n in subprocess.check_output(['ar', 't', lib], cwd=out,
                                                     text=True).splitlines() if n.endswith('.o')]
        (out/'fork.o').write_bytes(subprocess.check_output(['ar', 'p', lib, member], cwd=out))
        funcs = list(frame['collect_objs'](out))
        selected = {}
        for a, (key, _, _) in SPECS.items():
            if negative and a != WORD:
                continue
            selected[a], = [f for f in funcs if key in f[2]]
        return selected


def require_body(source, target, refs):
    for r in refs:
        off = r['offset']
        check(source[off:off+4] == bytes(4), 'nonzero object field')
    result = compare(source, target, refs)
    check(result['relocation_qualified'], 'outside RELA mismatch')
    return result


def destinations(a, body, refs):
    return [a+r['offset']+4+struct.unpack_from('<i', body, r['offset'])[0] for r in refs]


def measure(data, funcs):
    check(sha(data) == SHA, 'wrong target')
    tgt = frame['Target'](data)
    elf = ELFFile(io.BytesIO(data))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return data[pos:pos+n]

    def decode(a):
        f = tgt.fdes[a]
        check(tgt.table[a] == f['fde'], 'unwind index')
        body = read(a, f['range'])
        ins = {i.address: i for i in md.disasm(body, a)}
        check(sum(i.size for i in ins.values()) == len(body), 'instruction coverage')
        return body, ins

    dyn = {**GOT, **{k: v[0] for k, v in LOCS.items()}}
    rela = elf.get_section_by_name('.rela.dyn').data()
    actual = [(p, k, v) for p, k, v in struct.iter_unpack('<QQq', rela) if p in dyn]
    check(sorted(actual) == sorted((p, 8, v) for p, v in dyn.items()), 'relative bindings')
    _, parent = decode(0x2ce1dc0)
    callers = {}
    for site in (0x2ce21cd, 0x2ce225f):
        i, j = parent[site], parent[site+18]
        check(i.bytes[:3] == bytes.fromhex('488d15') and site+7+i.disp == SIG, 'callback')
        check(j.bytes[0] == 0xe8 and j.operands[0].imm == 0x232cfe0, 'vector call')
        callers[hex(site)] = [i.bytes.hex(), hex(j.address), j.bytes.hex()]
    rows, blob = [], b''
    for a, (_, n, expected) in SPECS.items():
        obj, idx, name = funcs[a]
        b = obj.section(idx)
        t, ins = decode(a)
        check(len(t) == len(b) == n, 'extent')
        refs = [i for i in ins.values() if i.mnemonic == 'call' or any(
            op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
            for op in i.operands)]
        rels = []
        for (off, kind, add, ref), dest, i in zip(obj.rel.get(idx, []), expected, refs, strict=True):
            sym, _, sec, _, _ = obj.syms[ref]
            sym = sym or obj.section_name(sec)
            check(add == -4 and off+4 == i.address+i.size-a and
                  a+off+4+struct.unpack_from('<i', t, off)[0] == dest, 'PC binding')
            r = dict(offset=off, type=kind, width=4, addend=add, symbol=sym, destination=hex(dest))
            if dest in funcs:
                check(kind == 4 and i.bytes[0] == 0xe8 and
                      sym.removeprefix('.text.') == funcs[dest][2], 'direct symbol')
            elif dest in GOT:
                target = GOT[dest]
                check(kind == 9 and i.bytes[:2] == b'\xff\x15' and target in tgt.fdes, 'GOT')
                if target in funcs:
                    check(sym == funcs[target][2], 'cross-crate symbol')
                else:
                    check(('unwrap_failed' if dest == 0x64df830 else 'panic_const_sub_overflow')
                          in sym, 'panic role')
                r['resolved'] = hex(target)
            elif dest in LOCS:
                path, file, line, col = LOCS[dest]
                check(kind == 2 and i.mnemonic == 'lea' and read(path, len(file)) == file.encode()
                      and read(dest+8, 16) == struct.pack('<QII', len(file), line, col), 'location')
                loc = obj.section(sec)
                check(len(loc) == 24 and obj.rel[sec][0][:3] == (0, 1, 0), 'object location')
                r.update(target_location=[file, line, col], source_location=list(struct.unpack_from('<II', loc, 16)))
            else:
                check(kind == 2 and i.mnemonic == 'lea' and obj.section(sec) == bytes(16), 'table')
                entries = []
                for j, (pos, ty, value, symbol) in enumerate(obj.rel[sec]):
                    at = dest+struct.unpack('<i', read(dest+4*j, 4))[0]
                    check(pos == j*4 and ty == 2 and obj.syms[symbol][2] == idx
                          and at == a+value-pos and at in ins, 'jump target')
                    entries.append(hex(at))
                check(len(entries) == 4, 'jump table length')
                r.update(jump_targets=entries, table_hex=read(dest, 16).hex())
            rels.append(r)
        check(destinations(a, t, rels) == expected, 'destinations')
        f = tgt.fdes[a]
        rows.append(dict(start=hex(a), size=n, symbol=name, offset=len(blob), register=a == SIG,
                         fde=hex(f['fde']), cie_va=hex(f['cie']), source_sha256=sha(b),
                         target_sha256=sha(t), relocations=rels,
                         asm=[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip()
                              for i in ins.values()],
                         **frame['extract_frame'](obj, idx), **require_body(b, t, rels)))
        blob += b
    alt, ins = decode(ALT)
    calls = [i.operands[0].imm for i in ins.values() if i.mnemonic == 'call']
    check(calls == [0x5821540]*2 and tgt.fdes[calls[0]]['range'] == 479, 'alternate callee')
    require_body(blob[:482], alt, rows[0]['relocations'])
    check(destinations(ALT, alt, rows[0]['relocations']) != SPECS[SIG][2], 'alternate accepted')
    rec = dict(target=dict(path=TARGET, sha256=SHA), windows=len(rows), rows=rows,
               callers=callers, alternate=dict(start=hex(ALT), calls=list(map(hex, calls)), credit=False))
    rec['unwind'] = frame['verify_records'](rec, tgt)
    return rec, blob


def controls(data, rec, blob):
    check(measure(data, build()) == (rec, blob), 'repeat build drift')
    obj, idx, _ = build(True)[WORD]
    bad = obj.section(idx)
    check(len(bad) == 224, 'negative build')
    print('without library scalar root', len(bad), sha(bad))
    count = 0
    for row in rec['rows']:
        start, n = row['offset'], row['size']
        b = blob[start:start+n]
        refs = row['relocations']
        for pos in (0, n-1, *(r['offset'] for r in refs)):
            mutation = bytearray(b)
            mutation[pos] ^= 1
            try:
                require_body(bytes(mutation), b, refs)
            except ValueError:
                count += 1
            else:
                raise AssertionError('accepted mutation')
    check(count == 27, 'control count')
    print('identical builds and rejected mutations', count)


def register(rec, blob):
    from vaults_registry_i3925 import load, upsert_windows
    path = str(HERE.relative_to(ROOT))
    evidence = path + '/records.json'
    source = path + '/bodies.bin'
    row, = [r for r in rec['rows'] if r['register']]
    check(int(row['start'], 16) == SIG and row['offset'] == 0, 'callback only')
    end = SIG + row['size']
    key = 'node115-re005-greeting-signature-2e3c0f0'
    old = load()['windows']
    check(not any(w['target'] == 'node115' and w['id'] != key and
                  w['start'] < end and w['end'] > SIG for w in old), 'registry overlap')
    entry = dict(id=key, component='serialization', target='node115', start=SIG, end=end,
                 label='bincode_fork greeting signature callback via 0x2cd7d90 (0x2e3c0f0)',
                 source_kind='first-party clean-room rebuild',
                 boundary_basis='Complete #115 FDE, CIE and CFA verified, rustc 1.95.0 unlinked',
                 target_body_sha256=row['target_sha256'], evidence=evidence,
                 source=dict(path=source, encoding='binary', offset=0,
                             length=row['size'], body_sha256=row['source_sha256']),
                 relocations=dict(path=evidence, pointer=['rows', 0, 'relocations']))
    print('replaced, added', upsert_windows([entry], 'research/byte-windows/fp-serialization.json',
                                           {source: sha(blob), evidence: sha((ROOT/evidence).read_bytes())}))


def main():
    parser = argparse.ArgumentParser()
    for flag in ('write', 'register', 'controls'):
        parser.add_argument('--' + flag, action='store_true')
    args = parser.parse_args()
    (ROOT/'work').mkdir(exist_ok=True)
    data = (ROOT/TARGET).read_bytes()
    print('RE-005 node #115', SHA, 'capstone', capstone.__version__)
    rec, code = measure(data, build())
    for r in rec['rows']:
        print(r['start'], 'raw', r['raw_equal_bytes'], 'of', r['size'],
              'non-reloc', r['equal_non_relocation_bytes'], 'register', r['register'])
    print(rec['unwind'])
    if args.controls:
        controls(data, rec, code)
    if args.write:
        (HERE/'records.json').write_text(json.dumps(rec, indent=2) + '\n', encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(code)
    check(rec == json.loads((HERE/'records.json').read_text(encoding="utf-8")) and
          code == (HERE/'bodies.bin').read_bytes(), 'committed evidence differs')
    if args.register:
        register(rec, code)


if __name__ == '__main__':
    main()
