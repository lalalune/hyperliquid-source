"""Counterpart of the greeting reader at the upper limb extent."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tarfile
import tempfile

from lower import ROOT, WI, PREFIX, HERE, h, three, check, sha, va, wide, get

GREETING = WI/(PREFIX+'greeting-signature')
prior = runpy.run_path(str(GREETING/'rebuild.py'))
SIG, LIMBS, WORD, SLOW, INVALID = 0x542efe0, 0x5821540, 0x5821250, 0x58225c0, 0x5822700
LOCS = {0x64b0f08: (0x437b43, 'impls', 499, 20), 0x64b0ff0: (0x434850, 'decoder', 93, 13)}
ARCHIVE = '36eaf5d7b090263e8150820482d5d93cd964a81e4019913c972f4edcc6edb740'


def build(thin):
    archive = next((Path.home()/'.cargo/registry/cache').glob('*/bincode-2.0.1.crate'))
    check(sha(archive.read_bytes()) == ARCHIVE, 'MIT bincode 2.0.1')
    with tarfile.open(archive, 'r:gz') as tar:
        unit = tar.extractfile('bincode-2.0.1/src/de/impl_core.rs').read()
    fork = prior['rpc']['fork']()
    decl = '    fn unclaim_bytes_read(&mut self, n: usize)'
    fork = fork.replace(decl+';', '    fn refund_first(&mut self, n: usize);\n'+decl+';')
    fork = fork.replace(decl+' {', '''    fn refund_first(&mut self, n: usize) {
        if let Some(_) = self.config.limit() {
            self.bytes_read -= n;
        }
    }
    #[inline]
''' + decl+' {')
    code = (GREETING/'array.rs').read_text()
    code = 'use collector::collect_into_array;\n'+code[code.index('impl Decode for [u64; 4]'):]
    code = (code[:code.index('        if let Err(error)')]+'        d.claim_bytes_read(32)?;\n'
            +code[code.index('        let mut words ='):])
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        (out/'collector.rs').write_bytes(unit)
        (out/'bincode_fork.rs').write_text(fork+'\n'+code)
        flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
                 '-Coverflow-checks=yes', '-Csymbol-mangling-version=v0']
        subprocess.run(flags+['--crate-type=rlib', '-Cembed-bitcode=yes', 'collector.rs'], cwd=out, check=True)
        flags.extend(['--extern', 'collector=libcollector.rlib', '-Ldependency=.'])
        subprocess.run(flags+['--crate-type=rlib', '-Cembed-bitcode=yes', '-Ccodegen-units=1',
                              'bincode_fork.rs'], cwd=out, check=True)
        settings = ['-Clto=thin', '-Ccodegen-units=16'] if thin else ['-Clto=off', '-Ccodegen-units=1']
        subprocess.run(flags+['--emit=obj', '--crate-name=node']+settings+[
            '--extern', 'bincode_fork=libbincode_fork.rlib', GREETING/'greeting.rs'], cwd=out, check=True)
        lib = 'libbincode_fork.rlib'
        member, = [n for n in subprocess.check_output(['ar', 't', lib], cwd=out,
                                                     text=True).splitlines() if n.endswith('.o')]
        (out/'fork.o').write_bytes(subprocess.check_output(['ar', 'p', lib, member], cwd=out))
        return list(h.frame['collect_objs'](out))


def trace(t, slots, thin):
    objs = build(thin)
    name, = [s for o, i, s in objs if '17GreetingSignature' in s]
    graph = wide.graph(1)
    edges = {a: graph[a] for a in (WORD, SLOW, INVALID)}
    edges[LIMBS] = [WORD]*4+[0x64b0f08, 0x64df830, 0x64b0ff0, 0x64df848]
    o, i = get(objs, name)
    b = o.section(i)
    calls = list(h.bundle['relocations'](o, i))
    first, second = calls
    check(first['symbol'] == second['symbol'] and first['type'] == second['type'] == 4, 'two groups')
    words = first['symbol'].removeprefix('.text.')
    if thin:
        check(len(b) == 482 and h.compare(b, t.body(SIG, 482), calls)['relocation_qualified'], 'caller')
        other, n = get(objs, words)
        check(len(other.section(n)) == 144, 'group negative')
        return dict(caller=b.hex(), calls=calls, group=other.section(n).hex(),
                    fields=list(h.bundle['relocations'](other, n)))
    check(len(b) == 486 and t.fdes[SIG]['range'] == 482, 'caller negative')
    caller = dict(body=b.hex(), fields=calls)
    todo, names, rows, blob = [(LIMBS, words)], {}, [], bytearray()
    while todo:
        a, name = todo.pop()
        if a in names:
            check(names[a] == name, 'shared symbol')
            continue
        names[a] = name
        o, i = get(objs, name)
        b = o.section(i)
        check(len(b) == t.fdes[a]['range'] and t.table[a] == t.fdes[a]['fde'], 'extent')
        z = t.body(a, len(b))
        ins = h.decode(z)
        rels = list(h.bundle['relocations'](o, i))
        pc = {p+x.size-4: x for p, x in ins.items() if 'rip' in x.op_str or x.mnemonic == 'call'}
        for r, (_, _, _, ref), dst in zip(rels, o.rel.get(i, []), edges[a], strict=True):
            x = pc.pop(r['offset'])
            check(r['width'] == 4 and r['addend'] == -4, 'field')
            r.update(destination=hex(dst), instruction=x.bytes.hex())
            sym = r['symbol']
            if dst == WORD:
                check(r['type'] == 4 and x.bytes[0] == 0xe8, 'scalar call')
                todo.append((dst, sym.removeprefix('.text.')))
            elif r['type'] == 9:
                role, dest = wide.SLOTS[dst]
                check(role in sym and slots[dst] == dest and x.bytes[:2] == b'\xff\x15', 'slot')
                r['resolved'] = hex(dest)
                if dest in edges:
                    todo.append((dest, sym))
            else:
                check(r['type'] == 2 and x.mnemonic == 'lea', 'PC32')
                if dst in LOCS:
                    path, part, line, column = LOCS[dst]
                    file = f'z_forks/bincode-fork/src/de/{part}.rs'.encode()
                    check(slots[dst] == path and va(t, path, len(file)) == file and
                          va(t, dst+8, 16) == struct.pack('<QII', len(file), line, column), 'target Location')
                    sec = o.syms[ref][2]
                    (off, kind, add, pathref), = o.rel[sec]
                    ptr, n, ln, col = struct.unpack('<QQII', o.section(sec))
                    source = three['symbol'](objs, o, pathref)[3][:n]
                    check((off, kind, add, ptr, source) == (0, 1, 0, 0, b'bincode_fork.rs'), 'object Location')
                    r['data'] = dict(target=[file.decode(), line, column], source=[source.decode(), ln, col])
                else:
                    r['data'] = wide.data_ref(t, slots, objs, o, i, ref, dst, a, ins)
        check(not pc, 'uncovered operand')
        rows.append(dict(start=hex(a), size=len(b), offset=len(blob), symbol=name, fde=hex(t.table[a]),
                         sha256=sha(b), target_sha256=sha(z), relocations=rels, **h.frame['extract_frame'](o, i),
                         **three['check_body'](a, b, z, rels)))
        blob.extend(b)
    check(names.keys() == edges.keys(), 'closure')
    return dict(target=dict(path=h.TARGET, sha256=h.SHA), windows=len(rows), rows=rows, caller=caller), bytes(blob)


def capture(t, slots):
    rec, blob = trace(t, slots, False)
    rec['thin'] = trace(t, slots, True)
    return rec, blob


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/h.TARGET).read_bytes()
    check(sha(data) == h.SHA, 'target')
    print('Linux x86-64 node #115', h.SHA)
    t = h.frame['Target'](data)
    slots = {a: d for a, k, d in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')) if k == 8}
    rec, blob = capture(t, slots)
    check((rec, blob) == capture(t, slots), 'repeat')
    print('frames', h.frame['verify_records'](rec, t))
    print('caller and group', len(rec['caller']['body'])//2, t.fdes[LIMBS]['range'],
          'thin', len(rec['thin']['caller'])//2, len(rec['thin']['group'])//2)
    prior_rows = json.loads((HERE/'records.json').read_text())['rows']
    shared = {r['start']: r for r in prior_rows}
    rows = rec['rows']
    for r in rows:
        a = int(r['start'], 16)
        b = blob[r['offset']:r['offset']+r['size']]
        three['controls'](t, r, b)
        if a in (SLOW, INVALID):
            other = shared[hex(a)]
            check(all(r[k] == other[k] for k in ('size', 'sha256', 'target_sha256')), 'shared reader')
            check([v['destination'] for v in r['relocations']] ==
                  [v['destination'] for v in other['relocations']], 'shared targets')
        if a == LIMBS:
            for k in range(4):
                fields = list(r['relocations'])
                fields[k] = dict(fields[k], destination='0x2cd7ac0')
                three['require_failure'](lambda: three['check_body'](a, b, t.body(a, len(b)), fields))
            print('rejected all four lower scalar substitutions')
        print(hex(a), len(b), r['raw_equal_bytes'], r['non_relocation_bytes'], len(r['relocations']))
    print('upper', len(rows), *(sum(r[k] for r in rows)
          for k in ('size', 'raw_equal_bytes', 'non_relocation_bytes')),
          'fields', sum(len(r['relocations']) for r in rows))
    for name, b in [('upper.bin', blob), ('upper.json', (json.dumps(rec, indent=1)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(b)
        check((HERE/name).read_bytes() == b, 'drift')
        print(sha(b), name)


if __name__ == '__main__':
    main()
