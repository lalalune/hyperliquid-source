"""RE-001 #3906. Compare four independently selected archive map visitors."""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-008-alt-state-decoders'))
import census as c
import fde_extents

# start -> (length, caller FDE, call, element reader, inner level, byte iterator)
CASES = {
    0x27d3ce0: (798, 0x18c9bc0, 0x18ca0b8, 0x264b790, False, True),
    0x27dbb20: (934, 0x1bca080, 0x1bca263, 0x1c35ed0, True, False),
    0x27fb8e0: (764, 0x18c9bc0, 0x18c9da3, 0x19505d0, False, False),
    0x2813940: (922, 0x1bca080, 0x1bca578, 0x264dc40, True, True),
}
GOT = {
    0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
    0x64df4c0: 0x1680cab, 0x64df520: 0x1681da0,
    0x64e66e8: 0x43bbe90, 0x64e68e8: 0x43bc980,
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def edge(t, caller, site, dst):
    if not (caller <= site and site + 5 <= t.fde[caller]):
        raise AssertionError()
    if not (t.read(site, 5) == b'\xe8' + struct.pack('<i', dst - site - 5)):
        raise AssertionError()


def unwind(t, obj, fn, frame):
    # Associate the source LSDA by the FDE's two actual relocations.
    [(i, pos)] = [(i, off) for i, s in enumerate(obj.sections) if s.name == '.eh_frame'
                  for off, (k, sym, add) in obj.relocs[i].items()
                  if k == 2 and sym['st_shndx'] == fn[3] and add == fn[4]]
    k, sym, add = obj.relocs[i][pos + 9]
    if not (k == 2 and add == 0):
        raise AssertionError()
    j = sym['st_shndx']
    if not (obj.sections[j].name.startswith('.gcc_except_table') and not obj.relocs[j]):
        raise AssertionError()
    lsda = obj.bytes(j)
    if not (t.read(frame['lsda'], len(lsda)) == lsda):
        raise AssertionError()
    eh = obj.bytes(i)
    n = struct.unpack_from('<I', eh, pos - 8)[0] + 4
    m = int.from_bytes(t.read(frame['fde'], 4), 'little') + 4
    if not (eh[pos+4:pos+9] == t.read(frame['fde'] + 12, 5) == struct.pack('<IB', len(fn[1]), 4)):
        raise AssertionError()
    code = eh[pos+13:pos-8+n]
    target = t.read(frame['fde'] + 21, m - 21)
    if not (code[:len(target)] == target and not any(code[len(target):])):
        raise AssertionError()
    return dict(frame, lsda_hex=lsda.hex(), cfi_hex=target.hex(), extra_source_nops=n-m)


def bindings(t, obj, fn, start, target):
    _, _, _, reader, inner, binary = CASES[start]
    grow, build, drop, row, vec = (
        (0x64e68e8, 0x2dabca0, 0x2325100, 0x2776e10, 0x2778fb0) if inner else
        (0x64e66e8, 0x2da77c0, 0x2324580, 0x277b6d0, 0x277cbf0))
    expected = ([0x64df480] + ([0x64df498] if binary else []) +
                [reader, grow, build, drop, 0x64df4a0, 0x5f7454, 0x18bdb30] +
                ([0x642e2b8, 0x64df520] if binary else [0x64df498]) +
                [0x64df4a0, 0x63f0a50, row, 0x64df4c0, vec, 0x63f0a50, 0x64df4c0])
    symbols = [s.name or obj.sections[s['st_shndx']].name.removeprefix('.text.')
               for _, _, s, _ in fn[2]]
    out = []
    for (off, kind, _, add), name, want in zip(fn[2], c.demangle(symbols), expected, strict=True):
        dst = start + off + 4 + struct.unpack_from('<i', target, off)[0]
        if not (add == -4 and dst == want):
            raise AssertionError()
        if dst in GOT:
            if not (kind == 9 and t.rel[dst] == GOT[dst] and GOT[dst] in t.fde):
                raise AssertionError()
        elif dst in (0x5f7454, 0x642e2b8):
            if not (kind == 2):
                raise AssertionError()
            name = 'duplicate key' if dst == 0x5f7454 else 'serde_core count overflow Location'
        else:
            if not (kind == 4 and (dst in t.fde or dst == 0x63f0a50)):
                raise AssertionError()
        out.append(dict(offset=off, type=kind, addend=add, symbol=name,
                        destination=hex(dst), pointee=hex(GOT[dst]) if dst in GOT else None))
    return out


def run(args):
    t = c.Target()
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    edge(t, 0x19505d0, 0x1950832, 0x1bca080)
    if not (t.read(0x5f7454, 13) == b'duplicate key'):
        raise AssertionError()
    if not (t.read(0x642e2b8 + 8, 16) == struct.pack('<QII', 64, 1096, 17)):
        raise AssertionError()
    if not (t.read(t.rel[0x642e2b8], 64).endswith(b'serde_core/src/de/value.rs')):
        raise AssertionError()
    symbols = {}
    for path in c.objects(args.deps, 'nested_seq'):
        obj = c.Obj(path)
        for fn in obj.funcs:
            if 'visit_seq' in fn[0] and 'ReadPrecompile' in fn[0] and 'MapVisitor' in fn[0]:
                name = c.demangle([fn[0]])[0]
                key = ('MapVisitor<nested_seq::ReadPrecompileInput' in name, 'SeqDeserializer<' in name)
                if not (key not in symbols):
                    raise AssertionError()
                symbols[key] = (obj, fn, name)
    print('node115', c.SHA)
    pool, rows = bytearray(), []
    for start, (length, caller, site, _, inner, binary) in CASES.items():
        edge(t, caller, site, start)
        obj, fn, name = symbols[inner, binary]
        body = fn[1]
        end = start + length
        target = t.read(start, length)
        if not (len(body) == length and frames[start]['end'] == t.fde[start] == end):
            raise AssertionError()
        counts, bad, data = c.operand_check(t, obj, fn, start)
        if not (not bad and b'duplicate key' in data):
            raise AssertionError()
        rel = bindings(t, obj, fn, start, target)
        metrics = c.byte_progress.compare(body, target, c.rows_for(fn))
        if not (metrics['relocation_qualified']):
            raise AssertionError()
        if not (not c.byte_progress.compare(body, bytes([target[0] ^ 1]) + target[1:], c.rows_for(fn))['relocation_qualified']):
            raise AssertionError()
        damaged = bytearray(target)
        damaged[rel[0]['offset']] ^= 1
        if not (c.byte_progress.compare(body, damaged, c.rows_for(fn))['relocation_qualified']):
            raise AssertionError()
        try:
            bindings(t, obj, fn, start, damaged)
        except AssertionError:
            pass
        else:
            raise ValueError('redirected malloc accepted')
        eh = unwind(t, obj, fn, frames[start])
        label = ('inner 88' if inner else 'outer 56') + ' B rows, ' + ('byte iterator' if binary else 'array')
        rows.append(dict(start=start, end=end, component='foundation', dependency=None,
                         symbol='SmallMap::visit_seq archive precompile ' + label + ' (layout probe)',
                         rust_symbol=name, offset=len(pool), body_sha256=sha(body),
                         target_body_sha256=sha(target), raw_equal_bytes=metrics['raw_equal_bytes'],
                         comparison=metrics, relocations=rel, operands=dict(counts), unwind=eh,
                         caller=hex(caller), call_site=hex(site)))
        pool.extend(body)
        print(hex(start), label, length, 'raw', metrics['raw_equal_bytes'], 'non-reloc',
              metrics['equal_non_relocation_bytes'], 'fields', len(rel), 'LSDA', len(eh['lsda_hex'])//2)
    doc = dict(target_sha256=c.SHA, crate='nested_seq', windows_total=len(rows),
               bytes_total=len(pool), raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows),
               unique_bodies=len({w['body_sha256'] for w in rows}), windows=rows)
    print('total', len(pool), 'raw', doc['raw_equal_bytes'], 'pool sha256', sha(pool))
    print('4 complete extents, caller edges, CFI, LSDA, opcode and redirected GOT controls passed')
    for filename, data in [('bodies.bin', pool), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE / filename).write_bytes(data)
        else:
            if not ((HERE / filename).read_bytes() == data):
                raise AssertionError(filename)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    run(parser.parse_args())
