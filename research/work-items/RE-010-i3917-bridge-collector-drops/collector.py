"""RE-010 #3917. Verify withdrawal cleanup destinations before and after linking."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
VOTES = HERE.with_name('RE-010-i3917-bridge-vote-drops')
sys.path.insert(0, str(HERE.with_name('RE-010-i3917-bridge-digest-rows')))
import census
import append as a
from compare import SHA, edge, fails, hash_bytes, need, rows, word

COLLECT, ITER, SLICE, ROW = 0x3dd51f0, 0x3d8ca90, 0x4531b70, 0x4530f10
VECTOR, RELEASE, TWIN = 0x3d8b9d0, 0x3da3970, 0x3d8a730
TREE, NEXT, RING = 0x393b100, 0x39061a0, 0x4590880
GUARD, VALUE, EMPTY = 0x4533ad0, 0x452dd80, 0x4536a60
FIRST, SECOND = 0x3911120, 0x3909ff0
GRAPH = {
    COLLECT: {1055: SLICE, 1066: SLICE, 1160: SLICE, 1188: VECTOR, 1207: ITER},
    ITER: {85: SLICE, 96: SLICE, 158: SLICE},
    SLICE: {131: TREE, 161: RING, 269: ROW},
    ROW: {91: RING, 154: TREE},
    VECTOR: {8: RELEASE},
    RELEASE: {142: TREE, 169: RING, 285: TWIN},
    TWIN: {91: RING, 154: TREE},
    TREE: {28: NEXT, 105: NEXT},
    RING: {126: VALUE, 174: VALUE, 221: VALUE, 254: VALUE, 270: GUARD},
    GUARD: {46: VALUE, 93: VALUE},
    VALUE: {151: FIRST, 279: SECOND, 312: EMPTY},
    EMPTY: {119: SECOND},
    FIRST: {}, SECOND: {}, NEXT: {},
}
GOT = {**a.SLOTS, 'malloc': (0x64df480, 0x6355830),
       '7raw_vec12handle_error': (0x64df498, 0x141e264)}
FLAGS = [*rows.FLAGS, '--cfg', 'outer', '-Ccodegen-units=4']


def build(path, config):
    path.mkdir()
    prefix = census.source().split('fn main()')[0]
    roots = (VOTES/'roots.rs').read_text().rstrip()
    need(roots.endswith('}'), 'main')
    (path/'p.rs').write_text(prefix+roots[:-1]+(HERE/'context.rs').read_text())
    extra = [] if config == 'collector' else ['--cfg', config]
    subprocess.run(['rustc', '+1.95.0', *FLAGS, *extra, 'p.rs'], cwd=path, check=True)
    files = sorted(path.glob('*.o'))
    subprocess.run(['ld', '-shared', '-o', path/'image.so', *files], check=True)
    objects = [rows.insert.Object(f) for f in files]
    symbols = {}
    for i, obj in enumerate(objects):
        obj.others = objects
        for name, kind, sec, start, size in obj.symbols:
            if kind == 2 and sec and size:
                symbols[i, name] = obj, sec, start, size
    return symbols


def validate(t, va, code, links, table):
    mask = {r['offset']+i for r in links for i in range(4)}
    need(len(mask) == 4*len(links) and all(0 <= i < len(code) and not code[i] for i in mask),
         'RELA placeholders')
    need(all(r['width'] == 4 and r['addend'] == -4 for r in links), 'RELA width or addend')
    body, ops = rows.rows.compare(t, va, code, links, table)
    calls = {}
    for r, op in zip(links, ops, strict=True):
        off, sym = r['offset'], r['symbol']
        dst = int(op['destination'], 16)
        if r['kind'] == 4:
            if sym == '_Unwind_Resume':
                need(dst == 0x63f0a50, 'unwind')
            else:
                need(dst == r.get('callee'), 'branch')
                edge(t, va, off, dst)
                calls[off] = dst
        elif r['kind'] == 9:
            want, = [value for name, value in GOT.items() if sym.endswith(name)]
            need((int(op['slot'], 16), dst) == want, 'GOT')
        else:
            need(r['kind'] == 2 and 'constant' in r and va in (FIRST, SECOND, NEXT, TREE) and
                 dst == {1741: 0x646ebc0, 1781: 0x646ebc0,
                         911: 0x646ebc0, 926: 0x646ec38, 807: 0x646ebc0, 822: 0x646ec38}[off],
                 'panic location')
    need(calls == GRAPH[va], 'graph')
    return ops, sum(x == y for x, y in zip(body, code, strict=True)), len(body)-len(mask)


def linked(path, keys):
    with (path/'image.so').open('rb') as f:
        elf = ELFFile(f)
        tab = elf.get_section_by_name('.symtab')
        out = {}
        for va, (_, name) in keys.items():
            sym, = tab.get_symbol_by_name(name)
            sec = elf.get_section(sym['st_shndx'])
            addr = sym['st_value']
            off = addr-sec['sh_addr']
            out[va] = addr, sec.data()[off:off+sym['st_size']]
        return out


def check_link(addr, body, off, dest):
    need(body[off-1] == 0xe8 and addr+off+4+word(body, off) == dest, 'linked destination')


def inspect(t, path, config):
    symbols = build(path, config)
    root = a.unique(symbols, '21spec_from_iter_nested', '11WithdrawKey')
    keys = {COLLECT: root}
    gaps = {'joint': {}, 'collector': {VECTOR: 92}, 'vector': {COLLECT: 693, ITER: 203}}[config]
    controls = []
    # The 92-byte vector uses another slice copy, unlike the target.
    alternate = -1
    records, blob = [], bytearray()
    for va in GRAPH:
        if va not in keys:
            continue
        key = keys[va]
        obj, sec, v, size = symbols[key]
        code = obj.content(sec)[v:v+size]
        links = []
        for pos, kind, add, sym in obj.relocations(sec):
            off = pos-v
            r = dict(offset=off, width=4, kind=kind, addend=add, symbol=rows.portable(sym))
            if kind == 2:
                r.update(symbol='constant', constant=rows.rows.constant(obj, sym))
            if kind == 4 and sym != '_Unwind_Resume':
                child = a.follow(symbols, key, sym)
                if va in gaps:
                    dest = {
                        COLLECT: {473: SLICE, 484: SLICE, 628: SLICE, 656: VECTOR, 675: ITER},
                        ITER: {86: SLICE, 97: SLICE, 162: SLICE},
                        VECTOR: {20: alternate},
                    }[va][off]
                else:
                    need(off in GRAPH[va], (hex(va), size, off, sym))
                    dest = GRAPH[va][off]
                r.update(callee=dest, unit=child[0])
                need(keys.setdefault(dest, child) == child, 'inconsistent object destination')
            links.append(r)
        if va in gaps:
            need(size == gaps[va] and len(t.body(va)) != size, 'control size')
            controls.append(dict(target=t.fdes[va], source=code.hex(), source_sha256=hash_bytes(code),
                           relocations=links, symbol=rows.portable(key[1]), unit=key[0]))
            continue
        name = '.gcc_except_table.'+key[1]
        table = obj.content(obj.names.index(name)) if name in obj.names else b''
        ops, raw, equal = validate(t, va, code, links, table)
        frames = a.unwind(t, va, obj, key[1], size)
        if table:
            fde, cie = a.frame(obj, key[1], size)
            fails(a.check_frame, t, va, fde[:21]+bytes([fde[21]^1])+fde[22:], cie)
        fails(validate, t, va, code[:-1], links, table)
        for i in (0, size-1):
            bad = bytearray(code)
            bad[i] ^= 1
            fails(validate, t, va, bad, links, table)
        if table:
            fails(validate, t, va, code, links, bytes([table[0]^1])+table[1:])
        for i, r in enumerate(links):
            fails(validate, t, va, code, links[:i]+links[i+1:], table)
            wrong = dict(r, addend=-3)
            fails(validate, t, va, code, links[:i]+[wrong]+links[i+1:], table)
        records.append(dict(target=t.fdes[va], target_sha256=hash_bytes(t.body(va)),
                            offset=len(blob), length=size, source_sha256=hash_bytes(code),
                            symbol=rows.portable(key[1]), unit=key[0], relocations=links,
                            operands=ops, raw_equal=raw, unmasked=equal, exception=table.hex(),
                            frames=frames))
        blob.extend(code)
    expected = set(GRAPH) if config != 'collector' else (set(GRAPH)-{RELEASE, TWIN}) | {alternate}
    need(set(keys) == expected, 'reachable set')
    need(len(set(keys.values())) == len(keys), 'collapsed definitions')
    image = linked(path, keys)
    for r in [*records, *controls]:
        va = r['target']['start']
        addr, text = image[va]
        code = bytes.fromhex(r['source']) if va in gaps else blob[r['offset']:r['offset']+r['length']]
        mask = {link['offset']+j for link in r['relocations'] for j in range(4)}
        need(len(code) == len(text) and all(x == y or i in mask for i, (x, y)
                                           in enumerate(zip(code, text))), 'linked bytes')
        r.update(linked_va=addr, linked_hex=text.hex())
        for link in r['relocations']:
            if 'callee' not in link:
                continue
            off = link['offset']
            dest = image[link['callee']][0]
            check_link(addr, text, off, dest)
            bad = bytearray(text)
            bad[off] ^= 1
            fails(check_link, addr, bad, off, dest)
            if link['callee'] in (ROW, TWIN) and config != 'collector':
                other = ROW if link['callee'] == TWIN else TWIN
                fails(check_link, addr, text, off, image[other][0])
            if link['callee'] == alternate:
                fails(check_link, addr, text, off, image[SLICE][0])
                r['alternate_slice'] = dest
    return records, bytes(blob), controls


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    need(hash_bytes((ROOT/'artifacts/node/115/hl-node').read_bytes()) == SHA, 'digest')
    t = rows.insert.Target()
    caller = edge(t, 0x388d4b0, 45, COLLECT)
    fails(edge, t, 0x388d4b0, 45, COLLECT+1)
    print('RE-010 #3917 Linux x86-64 node #115', SHA)
    print('rustc +1.95.0', *FLAGS, '[--cfg vector | --cfg joint] p.rs')
    print('ld -shared -o image.so *.o')
    union, blob, builds = {}, bytearray(), []
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        for name in ('collector', 'vector', 'joint'):
            result = inspect(t, Path(tmp)/(name+'1'), name)
            need(result == inspect(t, Path(tmp)/(name+'2'), name), 'repeat build')
            records, data, controls = result
            print(name, len(records), 'qualified FDEs', len(data), 'bytes')
            for c in controls:
                va = c['target']['start']
                print('extent mismatch', hex(va), len(bytes.fromhex(c['source'])), 'vs', len(t.body(va)))
            for r in records:
                va = r['target']['start']
                code = data[r['offset']:r['offset']+r['length']]
                if va in union:
                    old = union[va]
                    need(old['source_sha256'] == hash_bytes(code) and old['operands'] == r['operands']
                         and old['exception'] == r['exception'], 'overlap')
                    r['offset'] = old['offset']
                else:
                    r['offset'] = len(blob)
                    union[va] = r
                    blob.extend(code)
            builds.append(dict(name=name, records=records, unmatched=controls))
    need(set(union) == set(GRAPH), 'union')
    layouts = {}
    for va, r in union.items():
        layouts.setdefault(r['source_sha256'], []).append(va)
        print(hex(va), r['length'], r['raw_equal'], r['unmasked'], len(r['relocations']),
              len(bytes.fromhex(r['exception'])))
    need([set(g) for g in layouts.values() if len(g) > 1] == [{ROW, TWIN}], 'twin group')
    print('Unique VAs', len(union), 'object layouts', len(layouts))
    print('Bytes, raw, outside RELA, fields, internal calls',
          *(sum(r[k] for r in union.values()) for k in ('length', 'raw_equal', 'unmasked')),
          sum(len(r['relocations']) for r in union.values()), sum(map(len, GRAPH.values())))
    report = dict(sha256=SHA, caller=caller, layouts=list(layouts.values()), builds=builds)
    for name, data in [('records.json', (json.dumps(report, indent=1)+'\n').encode()),
                       ('bodies.bin', blob)]:
        if args.write:
            (HERE/name).write_bytes(data)
        else:
            need((HERE/name).read_bytes() == data, name)
    print('All three configurations repeated. Controls passed.')


if __name__ == '__main__':
    main()
