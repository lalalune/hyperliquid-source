"""RE-010 #3917. Three bridge vote destructors and their shared B-tree cursor."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT/'research/work-items/RE-010-i3917-bridge-append-cleanup'))
import append as a
from compare import SHA, edge, fails, hash_bytes, need, rows, word

DEPOSIT, FINAL, SIGNED, NEXT = 0x393a200, 0x393b100, 0x393cba0, 0x39061a0
CALLERS = {DEPOSIT: [(0x3cc9260, 300), (0x3cc9260, 631)],
           FINAL: [(0x4531b70, 131), (0x4530f10, 154)],
           SIGNED: [(0x3cceac0, 300), (0x3cceac0, 631)]}
FLAGS = [*rows.FLAGS, '-Ccodegen-units=2']


def compile_rows(path, narrow=False):
    path.mkdir(parents=True)
    pre, _ = (a.BASE/'probe.rs').read_text().split('#[cfg(outer)]', 1)
    src = pre.replace('../../../src/', str(ROOT/'src')+'/')+(HERE/'roots.rs').read_text()
    (path/'p.rs').write_text(src)
    extra = ['--cfg', 'narrow'] if narrow else []
    subprocess.run(['rustc', '+1.95.0', *FLAGS, *extra, 'p.rs'], cwd=path, check=True)
    files = sorted(path.glob('*.o'))
    objects = [rows.insert.Object(f) for f in files]
    symbols = {}
    for i, obj in enumerate(objects):
        obj.others = objects
        for name, kind, sec, start, size in obj.symbols:
            if kind == 2 and sec and size:
                symbols[i, name] = obj, sec, start, size
    drops = {k: v for k, v in symbols.items() if '13drop_in_place' in k[1]
             and '3map8IntoIter' in k[1] and '5Votes' in k[1]}
    roots = {DEPOSIT: a.unique(drops, '7Payload', 'Kj14_'),
             FINAL: a.unique(drops, 'IntoIterINt', '7NoVoter'),
             SIGNED: a.unique(drops, '7Payload', '9Signature')}
    need(len(set(roots.values())) == len(drops) == 3, 'distinct typed drops')
    if not narrow:
        subprocess.run(['ld', '-shared', '-o', path/'drops.so', *files], check=True)
    return symbols, roots


def linked(path, keys):
    # Check calls after a normal shared link, with no target placements.
    with (path/'drops.so').open('rb') as f:
        elf = ELFFile(f)
        tab = elf.get_section_by_name('.symtab')
        out = {}
        for va, (_, name) in keys.items():
            sym, = tab.get_symbol_by_name(name)
            sec = elf.get_section(sym['st_shndx'])
            start, size = sym['st_value'], sym['st_size']
            pos = start-sec['sh_addr']
            out[va] = start, sec.data()[pos:pos+size]
        return out


def check_link(va, image, code, links):
    addr, body = image[va]
    mask = {r['offset']+j for r in links for j in range(4)}
    need(len(body) == len(code) and all(x == y or i in mask for i, (x, y)
                                      in enumerate(zip(code, body))), 'link changed code')
    if va != NEXT:
        for off in (28, 105):
            need(body[off-1] == 0xe8 and addr+off+4+word(body, off) == image[NEXT][0],
                 'linked iterator destination')


def validate(t, va, code, links, table):
    mask = {r['offset']+j for r in links for j in range(4)}
    need(len(mask) == 4*len(links) and all(0 <= i < len(code) and not code[i] for i in mask),
         'object placeholders')
    body, ops = rows.rows.compare(t, va, code, links, table)
    calls = []
    for r, op in zip(links, ops, strict=True):
        off, kind = r['offset'], r['kind']
        dest = int(op['destination'], 16)
        need(r['width'] == 4 and r['addend'] == -4, 'RELA')
        if kind == 4:
            need('10dying_next' in r['symbol'] and dest == NEXT, 'iterator')
            edge(t, va, off, NEXT)
            calls.append(off)
        elif kind == 9:
            expect, = [v for k, v in a.SLOTS.items() if r['symbol'].endswith(k)]
            need((int(op['slot'], 16), dest) == expect, 'GOT')
        else:
            need(kind == 2 and 'constant' in r and
                 dest == (0x646ec38 if (va, off) == (NEXT, 926) else 0x646ebc0), 'location')
    need(calls == ([] if va == NEXT else [28, 105]), 'direct calls')
    return ops, sum(x == y for x, y in zip(body, code, strict=True)), len(body)-len(mask)


def inspect(t, path):
    symbols, keys = compile_rows(path)
    for va in CALLERS:
        obj, sec, v, _ = symbols[keys[va]]
        for off in (28, 105):
            sym, = [s for p, k, add, s in obj.relocations(sec) if (p-v, k, add) == (off, 4, -4)]
            key = a.follow(symbols, keys[va], sym)
            need('10dying_next' in key[1] and keys.setdefault(NEXT, key) == key,
                 'cursor is not shared')
    image = linked(path, keys)
    records, blob = [], bytearray()
    for va, key in keys.items():
        obj, sec, v, size = symbols[key]
        code = obj.content(sec)[v:v+size]
        links = []
        for pos, kind, add, sym in obj.relocations(sec):
            link = dict(offset=pos-v, width=4, kind=kind, addend=add, symbol=rows.portable(sym))
            if kind == 2:
                link.update(symbol='constant', constant=rows.rows.constant(obj, sym))
            links.append(link)
        table = obj.content(obj.names.index('.gcc_except_table.'+key[1]))
        frames = a.unwind(t, va, obj, key[1], size)
        ops, raw, equal = validate(t, va, code, links, table)
        check_link(va, image, code, links)
        addr, text = image[va]
        if va != NEXT:
            for off in (28, 105):
                bad = bytearray(text)
                bad[off] ^= 1
                fails(check_link, va, {**image, va: (addr, bad)}, code, links)
        fails(validate, t, va, code[:-1], links, table)
        for pos in (0, len(code)-1):
            bad = bytearray(code)
            bad[pos] ^= 1
            fails(validate, t, va, bad, links, table)
        fails(validate, t, va, code, links, bytes([table[0]^1])+table[1:])
        for i, r in enumerate(links):
            fails(validate, t, va, code, links[:i]+links[i+1:], table)
            if r['kind'] == 2:
                bad = dict(r, constant=dict(r['constant'], line=0))
                fails(validate, t, va, code, links[:i]+[bad]+links[i+1:], table)
        records.append(dict(target=t.fdes[va], target_sha256=hash_bytes(t.body(va)), offset=len(blob),
                            length=size, source_sha256=hash_bytes(code), unit=key[0],
                            symbol=rows.portable(key[1]), relocations=links, operands=ops,
                            raw_equal=raw, unmasked=equal, frames=frames, exception=table.hex(),
                            linked_va=addr, linked_hex=text.hex()))
        blob.extend(code)
    need(len({r['source_sha256'] for r in records}) == 4, 'duplicate layout')
    # The equal-size deposit and signature destructors have the same fields.
    # Their allocation sizes still distinguish the full bodies.
    for i, j in ((0, 2), (2, 0)):
        r, other = records[i], records[j]
        need(r['length'] == other['length'] and r['relocations'] == other['relocations'],
             'same extent and fields')
        off = other['offset']
        fails(validate, t, r['target']['start'], bytes(blob[off:off+r['length']]),
              r['relocations'], bytes.fromhex(r['exception']))
    return records, bytes(blob)


def control(path):
    symbols, keys = compile_rows(path, narrow=True)
    obj, sec, v, size = symbols[keys[SIGNED]]
    need(size == 111, 'narrow signature drop')
    return dict(target=SIGNED, size=size, source=obj.content(sec)[v:v+size].hex())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    need(hash_bytes((ROOT/'artifacts/node/115/hl-node').read_bytes()) == SHA, 'digest')
    t = rows.insert.Target()
    edges = [edge(t, parent, off, dest) for dest, calls in CALLERS.items() for parent, off in calls]
    for dest, calls in CALLERS.items():
        for parent, off in calls:
            fails(edge, t, parent, off, SIGNED if dest == DEPOSIT else DEPOSIT)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as d:
        records, blob = inspect(t, Path(d)/'one')
        need((records, blob) == inspect(t, Path(d)/'two'), 'two builds')
        negative = control(Path(d)/'narrow')
    report = dict(sha256=SHA, edges=edges, records=records, control=negative)
    for name, data in [('records.json', (json.dumps(report, indent=1)+'\n').encode()), ('bodies.bin', blob)]:
        if args.write:
            (HERE/name).write_bytes(data)
        else:
            need((HERE/name).read_bytes() == data, name)
        print(hash_bytes(data), name)
    print('Linux x86-64 #115', SHA)
    print('rustc +1.95.0', *FLAGS, 'p.rs')
    print('VA linked length raw_equal unmasked fields LSDA')
    for r in records:
        print(hex(r['target']['start']), hex(r['linked_va']), r['length'], r['raw_equal'],
              r['unmasked'], len(r['relocations']), len(bytes.fromhex(r['exception'])))
    print('narrow signature length', negative['size'])


if __name__ == '__main__':
    main()
