"""RE-010 #3920: test whether one guard build emits both called alloc functions."""
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-010-dex-approval-guard'))
import census as g

MEMCMP = 0x64dfb50
FLAGS = [x if x != '-Ccodegen-units=1' else '-Ccodegen-units=3' for x in g.FLAGS]
EDGES = {0xbf: (g.TREE, '11search_tree'), 0xe9: (g.FIND, '16binary_search_by')}


def rebuild(tmp, location=False):
    source = (g.HERE/'guard.rs').read_text(encoding="utf-8")
    # Inline the probe wrapper in Rust so the relocation itself names VecDeque.
    first = source.index('#[inline(never)]\npub fn find(')
    last = source.index('impl Entries {', first)
    source = (source[:first]+source[last:]).replace('find(d, key)', 'd.binary_search_by(|x| x.0.cmp(key))')
    if location:
        relative = 'l1/src/dex_registry/clearinghouses.rs'
        src = g.HERE.parent/'RE-007-i3920-dex-registry-approval'/relative
        path = tmp/relative
        path.parent.mkdir(parents=True)
        path.write_text(src.read_text(encoding="utf-8").replace('use support::Failure;', 'use crate::L1Error as Failure;'), encoding="utf-8")
        source = source.replace('UnknownPdi', 'NoDex').replace(
            'houses.get(pdi).ok_or(L1Error::NoDex).unwrap()', 'clearinghouses::get(houses, pdi)')
        source += f'\n#[path="{relative}"] mod clearinghouses;\n'
    (tmp/'guard.rs').write_text(source, encoding="utf-8")
    subprocess.run(g.RUST+FLAGS+['guard.rs'], cwd=tmp, check=True)
    found = {}
    for path in sorted(tmp.glob('*.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for s in obj.get_section_by_name('.symtab').iter_symbols():
            if s['st_info']['type'] != 'STT_FUNC' or not s['st_size']:
                continue
            if not any(token in s.name for token in ('guard5guard', '11search_tree', '16binary_search_by')):
                continue
            g.require(s.name not in found, 'ambiguous definition')
            sec = obj.get_section(s['st_shndx'])
            g.require(s['st_value'] == 0 and s['st_size'] == sec.data_size, 'partial section')
            found[s.name] = (sec.data(), [dict(offset=i, type=k, addend=a, width=4, symbol=name)
                                         for i,k,a,name,_ in g.relocations(obj, sec)])
    return g.digest(source.encode()), found


def check(image, fdes, funcs):
    def target(va):
        return g.read(image, va, fdes[va]['end']-va, '.text')
    name, = [k for k in funcs if 'guard5guard' in k]
    guard, rows = funcs[name]
    g.require(guard == (g.HERE/'bodies.bin').read_bytes(), 'guard bytes')
    g.require([r['offset'] for r in rows] == list(g.PINS), 'guard relocation offsets')
    for row in rows:
        off = row['offset']
        part, kind, dest = g.PINS[off]
        g.require(row['type'] == kind and row['addend'] == -4 and
                  (off in EDGES or part in row['symbol']) and
                  g.destination(target(g.START), g.START, off) == dest, 'guard operand')
    report = [dict(symbol=name, frame=fdes[g.START], relocations=rows,
                   comparison=g.bp.compare(guard,target(g.START),rows))]
    for off,(va,part) in EDGES.items():
        sym, = [r['symbol'] for r in rows if r['offset'] == off]
        g.require(part in sym and sym in funcs, 'wrong callee')
        body, rels = funcs[sym]
        t = target(va)
        cmp = g.bp.compare(body,t,rels)
        g.require(cmp['relocation_qualified'] and len(rels) == (1 if va == g.TREE else 5), sym)
        placed = bytearray(body)
        for r in rels:
            g.require((r['symbol'],r['type'],r['addend']) == ('memcmp',9,-4), 'import')
            pos = r['offset']
            struct.pack_into('<i', placed, pos, MEMCMP+r['addend']-(va+pos))
        g.require(placed == t, 'GOT placement')
        placed[rels[0]['offset']] ^= 8
        g.require(placed != t and g.bp.compare(placed,t,rels)['relocation_qualified'], 'wrong GOT')
        report.append(dict(symbol=sym, frame=fdes[va], relocations=rels, comparison=cmp,
                           unplaced_sha256=g.digest(body), placed_and_target_sha256=g.digest(t)))
    return report


def main():
    data = g.BINARY_PATH.read_bytes()
    g.require(g.digest(data) == g.EXPECTED_BINARY_SHA256, 'node digest')
    node = ELFFile(io.BytesIO(data))
    fdes = {r['start']:r for r in g.eh_frame_records(data)[1]}
    g.inspect_target(node, fdes)
    with tempfile.TemporaryDirectory(dir=g.ROOT/'work') as a, tempfile.TemporaryDirectory(dir=g.ROOT/'work') as b:
        sha, funcs = rebuild(Path(a))
        g.require((sha,funcs) == rebuild(Path(b)), 'second build')
    report = check(node, fdes, funcs)
    for row in report:
        cmp = row['comparison']
        print(hex(row['frame']['start']), cmp['raw_equal_bytes'], '/', cmp['bytes'], 'qualified', cmp['relocation_qualified'])
    bad = dict(funcs)
    sym = report[1]['symbol']
    bad[sym] = (bytes([bad[sym][0][0]^1])+bad[sym][0][1:],bad[sym][1])
    try:
        check(node, fdes, bad)
    except ValueError:
        print('rejected changed tree opcode and both wrong GOT placements')
    else:
        raise ValueError('accepted changed opcode')
    raw = json.dumps(dict(node115=g.digest(data), source_sha256=sha, flags=FLAGS,
                          memcmp_got=hex(MEMCMP), records=report),indent=2)+'\n'
    path = HERE/'comparison.json'
    if sys.argv[1:] == ['--write']:
        path.write_text(raw, encoding="utf-8")
    g.require(path.read_text(encoding="utf-8") == raw, 'comparison drift')


if __name__ == '__main__':
    main()
