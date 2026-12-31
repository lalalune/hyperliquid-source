"""Compare the storage point task's actual post-ThinLTO object, never executing it."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/'research/work-items/RE-009-i3910-archive-tx-placement'))
from check import addresses, one, prior, require, SHA, sha, word
from visitor import data, frame, read, rows, secs
from byte_progress import compare, relaxation_bytes

START = 0x2b2be60
N = 1681
WINDOW_PREFIX = 'node115-storage-point-task-2b2be60'


def extract(deps):
    for path in sorted(deps.glob('block_join-*.block_join.*.rcgu.o')):
        with path.open('rb') as f:
            obj = ELFFile(f)
            syms = obj.get_section_by_name('.symtab')
            for s in syms.iter_symbols():
                if s['st_info']['type'] != 'STT_FUNC' or 'task3raw4poll17' not in s.name or s['st_size'] != N:
                    continue
                text = obj.get_section(s['st_shndx'])
                require(s['st_value'] == 0 and len(text.data()) == N, 'function extent')

                def edges(section):
                    for r in obj.get_section_by_name('.rela'+section).iter_relocations():
                        sym = syms.get_symbol(r['r_info_sym'])
                        name = sym.name or obj.get_section(sym['st_shndx']).name
                        yield r['r_offset'], (name, r['r_info_type'], r['r_addend'])

                refs = dict(edges(text.name))
                require('BlockReader5point' in refs[0x219][0] and refs[0x219][1:] == (4, -4),
                        'point relocation')
                eh = obj.get_section_by_name('.eh_frame').data()
                pointers = dict(edges('.eh_frame'))
                pos = one(i for i, ref in pointers.items() if ref == (text.name, 2, 0))-8
                fde = frame(eh, pos)
                ls = '.gcc_except_table.'+s.name
                require(pointers[pos+17] == (ls, 2, 0), 'LSDA link')
                table = refs[0x6a][0]
                jumps = list(edges(table))
                require(len(jumps) == 4 and all(o == 4*i and k == 2 and label == text.name
                        for i, (o, (label, k, _)) in enumerate(jumps)), 'dispatch relocations')
                addends = [ref[2] for _, ref in jumps]
                print('object FDE', fde.hex())
                yield text.data(), refs, addends, fde, obj.get_section_by_name(ls).data()


def stable(symbol):
    symbol = re.sub(r'\.llvm\.\d+$', '', symbol)
    symbol = re.sub(r'17h[0-9a-f]{16}E$', '', symbol)
    return re.sub(r'anon\.[0-9a-f]{32}\.', 'anon.', symbol)


def check_guard(deps, refs):
    # Follow the poll's compiler relocation to the guard, then its two
    # relocations to the same Stage destructor as the poll.
    guard = refs[0x62f][0].removeprefix('.text.')
    stage = one({sym for sym, kind, _ in refs.values() if '..Stage$' in sym and kind == 4})
    require('..Guard$' in guard and 'async_reader..block$' in stage, 'task symbols')
    found = {}
    for path in deps.glob('block_join-*.block_join.*.rcgu.o'):
        with path.open('rb') as fp:
            obj = ELFFile(fp)
            syms = obj.get_section_by_name('.symtab')
            for sym in syms.iter_symbols():
                if sym.name not in (guard, stage) or sym['st_info']['type'] != 'STT_FUNC':
                    continue
                section = obj.get_section(sym['st_shndx'])
                require(sym['st_value'] == 0 and sym['st_size'] == len(section.data()), 'helper extent')
                require(sym.name not in found, 'duplicate helper')
                found[sym.name] = section.data()
                if sym.name == guard:
                    calls = [r['r_offset'] for r in obj.get_section_by_name('.rela'+section.name).iter_relocations()
                             if r['r_info_type'] == 4 and syms.get_symbol(r['r_info_sym']).name == stage]
                    require(calls == [115, 207], 'guard stage calls')
                    b = read(0x2ab9190, 258)
                    require(all(b[o-1] == 0xe8 and 0x2ab9190+o+4+word(b, o) == 0x2ab3c40
                                for o in calls), 'stage targets')
    prior_body = ROOT/'research/work-items/RE-009-i3910-storage-residual-rebuilds/bodies.bin'
    require(found[guard] == prior_body.read_bytes()[135:393], 'previous guard object')
    require(len(found[stage]) == 311, 'stage negative')
    print('guard 0x2ab9190 prior object 258/258', sha(found[guard]))
    print('stage calls +0x73 +0xcf -> 0x2ab3c40, negative 311 vs 236', sha(found[stage]))


def check(deps):
    body, refs, addends, fde, lsda = one(extract(deps))
    target = read(START, N)
    a = one(e['fde'] for e in rows if e['start'] == START)
    native = read(a, 4+word(read(a, 4), 0))
    ls = a+17+word(native, 17)
    require(a+8+word(native, 8) == START and word(native, 12) == N and native[16] == 4,
            'target FDE')
    require(native[:4]+native[12:17]+native[21:] == fde[:4]+fde[12:17]+fde[21:], 'CFI')
    require(len(lsda) == 196 and read(ls, 196) == lsda != read(ls+1, 196), 'exception table')
    dyn, stub = addresses(data, secs)
    require(dyn[0x6449510] == ('relative', START) and
            read(0x6449548, 24) == struct.pack('<QQQ', 0x420, 0x20, 0x30), 'point task table')
    require(dyn[0x64494c0] == ('relative', 0x2b230d0), 'range table control')
    require(Counter(k for _, k, _ in refs.values()) == {2:16, 4:12, 9:35, 22:7, 23:4}, 'RELA counts')
    fields, mask = [], set()
    for off, (symbol, kind, add) in sorted(refs.items()):
        require(body[off:off+4] == bytes(4), 'nonzero object field')
        r = dict(offset=off, kind=kind, addend=add, symbol=stable(symbol))
        mask.update(range(off, off+4))
        value = word(target, off)
        if kind == 22:
            require('CONTEXT' in symbol and add == -4 and value == -0x1130, 'Tokio TLS')
            r.update(relaxation='gottpoff-ie-le', displacement=value)
            mask.update(relaxation_bytes(body, target, off, kind, r['relaxation']))
        elif kind == 23:
            require('LOCAL_PANIC_COUNT' in symbol and value == -0x460+add, 'panic TLS')
            r.update(tls_offset=-0x460, displacement=value)
        else:
            dest = START+off+4+value
            r.update(destination=hex(dest))
            if kind == 9:
                r['slot'] = dyn[dest]
            if symbol == '_Unwind_Resume':
                require(dest == stub, 'resume')
        fields.append(r)
    by_off = {r['offset']:r for r in fields}
    base = int(by_off[0x6a]['destination'], 16)
    jumps = [START+add-4*i for i, add in enumerate(addends)]
    table = struct.pack('<4i', *(d-base for d in jumps))
    require(all(START <= d < START+N for d in jumps) and
            read(base, 16) == table != read(base+4, 16), 'task branch table')
    print('switch', hex(base), [hex(d) for d in jumps])
    require(by_off[0x219]['destination'] == '0x2698f40' and target[0x218] == 0xe8, 'point call')
    require(by_off[0x204]['destination'] == '0x644ab80' and refs[0x204][1] == 2, 'caller Location')
    loc = 0x644ab80
    require(read(loc+8, 16) == struct.pack('<QII', 22, 29, 26) and
            read(dyn[loc][1], 22) == b'db/src/block_reader.rs', 'Location data')
    require(by_off[0x62f]['destination'] == '0x2ab9190', 'poll guard')
    check_guard(deps, refs)
    result = compare(body, target, fields)
    require(result['relocation_qualified'] and len(mask) == 317, 'comparison')
    # Exhaustive bit corruption on the projected byte stream. Separately test
    # that the comparator rejects an instruction mutation at a TLS relaxation.
    visible = [i for i in range(N) if i not in mask]
    def project(b):
        return bytes(b[i] for i in visible)
    expected = project(target)
    require(project(body) == expected, 'projection')
    for i in visible:
        bad = bytearray(body)
        bad[i] ^= 1
        require(project(bad) != expected, 'bit control')
    for delta in (-1, 1):
        require(project(read(START+delta, N)) != expected, 'shift')
    for test in ('tls', 'point', 'truncated'):
        bad = bytearray(target)
        if test == 'tls':
            bad[0x85] ^= 1
        elif test == 'point':
            bad[0x218] ^= 1
        else:
            bad.pop()
        try:
            accepted = compare(body, bad, fields)['relocation_qualified']
        except ValueError:
            accepted = False
        require(not accepted, test)
    return dict(start=START, end=START+N, source_offset=0, source_body_sha256=sha(body), target_sha256=sha(target),
                switch=dict(base=base, addends=addends, targets=jumps, raw=table.hex()),
                fde=hex(a), lsda=hex(ls), lsda_hex=lsda.hex(), cfi_hex=fde[21:].hex(),
                relocations=fields, comparison=result), body


def build_delta(records, bodies_sha, census_sha):
    p = HERE.relative_to(ROOT).as_posix()
    c, b = p+'/census.json', p+'/bodies.bin'
    r = one(records)
    require(r['source_body_sha256'] == bodies_sha, 'compiler body')
    row = dict(id=WINDOW_PREFIX, label='Tokio 1.52.3 raw::poll for archive block point task',
               component='storage', dependency='vendored-crates', target='node115',
               start=START, end=START+N, target_body_sha256=r['target_sha256'],
               source=dict(path=b, offset=0, length=N, encoding='binary', body_sha256=bodies_sha),
               source_kind='published-crate rebuild',
               boundary_basis='Complete FDE, CFI and LSDA, task vtable, BlockReader::point call and STT_FUNC',
               evidence=c, relocations=dict(path=c, pointer=['records', 0, 'relocations']))
    return dict(windows=[row], evidence_sha256={b:bodies_sha, c:census_sha})


def register_storage():
    from register_census_delta import register
    index = ROOT/'research/byte-windows.json'
    shard = ROOT/'research/byte-windows/fp-storage.json'
    require(str(shard.relative_to(ROOT)) in json.loads(index.read_bytes())['shards'], 'shard')
    register(HERE)
    doc = json.loads(index.read_bytes())
    row = one(w for w in doc['windows'] if w['id'] == WINDOW_PREFIX)
    doc['windows'].remove(row)
    storage = json.loads(shard.read_bytes())
    storage['windows'].append(row)
    shard.write_text(json.dumps(storage, separators=(',', ':'), sort_keys=True)+'\n')
    index.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    print('RE-009 #3910 Linux x86-64 node #115', SHA)
    row, code = check(args.deps)
    doc = dict(target_sha256=SHA, records=[row])
    for name, raw in [('bodies.bin', code), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)
    print('0x2b2be60..0x2b2c4f1 raw', row['comparison']['raw_equal_bytes'], '/ 1681, outside fields 1364/1364')
    print('FDE', row['fde'], 'LSDA', row['lsda'], '196/196')
    print('PASS table, Location, 1364 bit flips, shifts, TLS opcode, point opcode, truncation')
    if args.register:
        register_storage()
