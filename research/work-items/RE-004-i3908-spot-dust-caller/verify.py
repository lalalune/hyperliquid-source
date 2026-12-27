#!/usr/bin/env python3
"""Check #115 dust selector, Rayon collector, all their RIP references and the caller chain."""
# SPDX-License-Identifier: MIT
import argparse
from collections import defaultdict
from functools import lru_cache
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/unwind_compare_115.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp
import unwind_compare_115 as unwind
from byte_progress import digest as sha, require as check

REL = 'research/work-items/' + HERE.name
SHARD = HERE.parents[1] / 'byte-windows/assets-spot-dust-caller.json'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SELECT, EXTEND = 0x38d9ee0, 0x3d9d790
CHAIN = (
    (0x54a9c70, 0x54acee6, 0x3bf6950),
    (0x3bf6950, 0x3bf7ab5, 0x3c6e0e0),
    (0x3c6e0e0, 0x3c6e11e, EXTEND),
    (EXTEND, 0x3d9d826, 0x3ec0620),
    (0x3ec0620, 0x3ec0699, 0x3915260),
    (0x3915260, 0x3915323, SELECT),
)
# Offsets identify the start of each rel32 field in its target function.
REFS = {
    EXTEND: {
        0x38: 0x5bbd780, 0x4e: 0x64e4e70, 0x97: 0x3ec0620, 0xdb: 0x647a740,
        0xe1: 0x64df520, 0x17e: 0x64df4a0, 0x1d8: 0x64df508, 0x1f2: 0x3da66a0,
        0x20d: 0x64df4a0, 0x22b: 0x43bd910, 0x254: 0x4592030, 0x279: 0x43bd910,
        0x2a3: 0x3d86cf0, 0x2d4: 0x64df4a0, 0x2dc: 0x4592030, 0x2eb: 0x4592030,
        0x2f3: 0x63f0a50, 0x2f9: 0x64df4c0,
    },
    SELECT: {
        0x5e: 0x4557b0, 0x66: 0x450f10, 0x8a: 0x455bb0, 0x92: 0x4543c0,
        0xe7: 0x64dfb50, 0x29b: 0x6476678, 0x5cb: 0x46dfb90, 0x615: 0x434f660,
        0x6a6: 0x4597b8, 0x6af: 0x64e0f70, 0x70c: 0x64e0f78, 0x78b: 0x64e0aa0,
        0x885: 0x4679d4, 0x88c: 0x4679d8, 0x893: 0x4679d0, 0x928: 0x3ce4890,
        0xa3b: 0x64df4a0, 0xa4a: 0x6476a48, 0xa50: 0x64df830, 0xa87: 0x3908620,
        0xaa1: 0x64768d8, 0xaaa: 0x646ebd8, 0xab0: 0x64df830, 0xab9: 0x646aa60,
        0xac2: 0x647dc08, 0xad8: 0x64df620, 0xaee: 0x38ff4b0, 0xaf6: 0x63f0a50,
        0xafc: 0x64df4c0,
    },
}
LOCATIONS = {
    0x647a740: ('iter/traits/accum.rs', 204, 1),
    0x6476678: ('l1/src/spot_meta.rs', 590, 25),
    0x6476a48: ('l1/src/spot_meta.rs', 1206, 57),
    0x64768d8: ('l1/src/spot_meta.rs', 119, 33),
    0x647dc08: ('l1/src/books.rs', 14, 16),
    0x646ebd8: ('btree/navigate.rs', 534, 47),
    0x646aa60: ('btree/navigate.rs', 161, 36),
}
GOT = {
    0x64e4e70: 0x5bbc210, 0x64df520: 0x1681da0, 0x64df4a0: 0x635de30, 0x64df508: 'memcpy',
    0x64df4c0: 0x1680cab, 0x64dfb50: 'memcmp', 0x64e0f70: 0x15ed960, 0x64e0f78: 0x162a9a0,
    0x64e0aa0: 0x16290d0, 0x64df830: 0x1680c10, 0x64df620: 0x1680cbf,
}
SYMBOLS = {
    0x5bbd780: 'WORKER_THREAD_STATE', 0x5bbc210: 'global_registry',
    0x3ec0620: 'bridge_producer_consumer::helper', 0x1681da0: 'panic_const_add_overflow',
    0x635de30: '_rjem_sdallocx', 0x3da66a0: 'Vec<', 0x43bd910: 'do_reserve_and_handle',
    0x4592030: 'LinkedList<', 0x3d86cf0: 'drop_in_place', 0x63f0a50: '_Unwind_Resume',
    0x1680cab: 'panic_in_cleanup', 'memcpy': 'memcpy',
}
# Common ELF readers follow the companion SpotMeta JSON reconstruction.
def frame_summary(frame):
    return dict(size=frame['range'], cie=frame['cie'].hex(), cfa=frame['cfa'].hex(),
                personality=frame['personality'], types=list(frame['types'] or ()),
                lsda_sha256=sha(frame['lsda'] or b''), sites=len(frame['sites'] or ()))


def read(image, va, count):
    for sec in image.secs.values():
        base = sec['address']
        if base and base <= va and va + count <= base + sec['size']:
            off = sec['offset'] + va - base
            return image.data[off:off + count]
    raise ValueError(f'no data at {va:#x}')


def target():
    image = unwind.load_target()
    check(sha(image.data) == SHA, 'wrong #115 target')
    names = [s[0] for s in image._symtab('.dynsym', '.dynstr')]
    for section in ('.rela.dyn', '.rela.plt'):
        s = image.secs[section]
        for offset, info, add in struct.iter_unpack('<QQq', read(image, s['address'], s['size'])):
            if (info & 0xffffffff) in (6, 7) and not add:
                image.slots[offset] = names[info >> 32]
    return image


def relative(image, va):
    return va + 4 + struct.unpack('<i', read(image, va, 4))[0]


def pointee(image, slot):
    return int(image.slots[slot], 16)


@lru_cache(None)
def demangle(symbol):
    text = subprocess.check_output(['c++filt', '-s', 'rust', symbol], text=True).strip()
    return re.sub(r'\[[a-f0-9]{1,16}\]|\.llvm\.[0-9]+$', '', text)


class Build:
    def __init__(self, directory):
        self.symbols = defaultdict(list)
        self.functions = []
        for path in sorted(directory.glob('filter-*.rcgu.o.rcgu.o')):
            obj = unwind.Object(path.read_bytes())
            for name, kind, section, offset, size in obj.syms:
                if name and 0 < section < len(obj.sh):
                    self.symbols[obj.text(name)].append((obj, section, offset, size))
            for names, section, offset, size in obj.functions():
                for name in names:
                    self.functions.append((name, obj, section, offset, size))

    def resolve(self, obj, index):
        name, kind, section, offset, size = obj.syms[index]
        if section:
            return obj, section, offset, size
        hits = self.symbols[obj.text(name)]
        check(len(hits) <= 1, f'ambiguous external {obj.text(name)}')
        return hits[0] if hits else None


def fields(obj, section, start, size):
    return [(at - start, *r) for at, r in sorted(obj.relocations(section).items())
            if start <= at < start + size]


def mask(relocs):
    return [dict(offset=at, type=kind, addend=add) for at, kind, idx, add in relocs]


def helper(image, build, obj, index, va):
    symbol = obj.symbol(index)
    n = image.fdes[va]['end'] - va
    ts = image.body(va, n)
    row = dict(symbol=demangle(symbol), target_bytes=n, target_sha256=sha(ts))
    ref = build.resolve(obj, index)
    if not ref:
        return dict(row, status='external')
    o, sh, at, size = ref
    check(bool(o.sh[sh][2] & 4), f'expected function at {va:#x}')
    if size == 0:
        size = o.sh[sh][5] - at
    data, rels = o.body(sh, at, size)
    row.update(compiled_bytes=size, compiled_sha256=sha(data))
    if n != size:
        return dict(row, status='size')
    if not unwind.same_code(data, rels, ts) or not o.relaxed(sh, at, data, ts):
        ignore = {i for start, count in rels for i in range(start, start + count)}
        offsets = [i for i in range(size) if data[i] != ts[i] and i not in ignore]
        return dict(row, status='code', differences=len(offsets), first=offsets[:4])
    frame = o.frame(sh, at)
    result = unwind.cause(frame, image.frame(va)) if frame else 'absent'
    return dict(row, status='body', unwind=result)


def record(image, va):
    size = image.fdes[va]['end'] - va
    return dict(start=va, end=va + size, sha256=sha(image.body(va, size)))


def call_path(image):
    rows = []
    for src, site, dst in CHAIN:
        h = record(image, src)
        raw = read(image, site, 6)
        if raw.startswith(b'\xff\x15'):
            slot = relative(image, site + 2)
            check(slot == 0x64e78c8 and pointee(image, slot) == dst, 'caller GOT slot')
            h['slot'] = slot
        else:
            check(raw[0] == 0xe8 and relative(image, site + 1) == dst, 'caller direct call')
        check(src <= site and site + (6 if 'slot' in h else 5) <= h['end'], 'call outside extent')
        rows.append(dict(h, call=site, destination=dst))
    return rows


def location(image, va):
    lit = pointee(image, va)
    size, line, col = struct.unpack('<QII', read(image, va + 8, 16))
    path = read(image, lit, size).decode('ascii')
    ending, ln, cn = LOCATIONS[va]
    check(path.endswith(ending) and (ln, cn) == (line, col), 'wrong location')
    return dict(literal=lit, path=path, line=line, column=col)


def reference(image, va):
    if va in LOCATIONS:
        return location(image, va)
    if va in GOT:
        goal = GOT[va]
        if isinstance(goal, str):
            check(image.slots[va] == goal, 'import')
            return dict(import_name=goal)
        check(pointee(image, va) == goal, 'GOT destination')
        return record(image, goal)
    if va == 0x63f0a50:
        slot = relative(image, va + 2)
        check(read(image, va, 2) == b'\xff\x25' and image.slots[slot] == '_Unwind_Resume', 'PLT')
        return dict(slot=slot, import_name=image.slots[slot])
    if va in image.fdes:
        return record(image, va)
    sizes = {0x4557b0: 16, 0x450f10: 16, 0x455bb0: 16, 0x4543c0: 16,
             0x4597b8: 8, 0x4679d0: 4, 0x4679d4: 4, 0x4679d8: 4}
    return dict(literal=read(image, va, sizes[va]).hex())


def edges(image, start, body):
    edges = []
    for offset, expected in REFS[start].items():
        dst = start + offset + 4 + struct.unpack_from('<i', body, offset)[0]
        check(dst == expected, f'displacement {start + offset:#x}')
        edges.append(dict(offset=offset, destination=dst, **reference(image, dst)))
    return edges


def target_proof(image):
    roots = []
    for start, n in ((EXTEND, 765), (SELECT, 2816)):
        h = record(image, start)
        check(h['end'] == start + n, f'extent at {start:#x}')
        roots.append(dict(h, frame=frame_summary(image.frame(start)),
                          references=edges(image, start, image.body(start, n))))
    check(struct.unpack('<d', read(image, 0x4597b8, 8)) == (1209600.,), '14 days')
    check(struct.unpack('<III', read(image, 0x4679d0, 12)) == (0x7fffd6de, 86399, 999999999),
          'latest timestamp fallback')
    return dict(sha256=SHA, calls=call_path(image), roots=roots)


def compiled_location(image, build, obj, index, va):
    o, sec, at, n = build.resolve(obj, index)
    data = o.section(sec)[at:at+24]
    (off, kind, k, add), = fields(o, sec, at, 24)
    check((off, kind) == (0, 1) and data[:8] == bytes(8), 'location R_X86_64_64')
    check(data[8:] == read(image, va + 8, 16), 'location file length/line/column')
    f, s, a, _ = build.resolve(o, k)
    length = struct.unpack_from('<Q', data, 8)[0]
    path = f.section(s)[a + add:a + add + length]
    loc = location(image, va)
    check(path.decode() == loc['path'], 'compiled path')
    return dict(loc, raw=data.hex(), type=kind, addend=add)


def extract(image, build, fn):
    name, obj, sec, at, size = fn
    check(size == 765 and 'par_extend' in name and 'UserState' in name, 'Rayon instantiation')
    body = obj.body(sec, at, size)[0]
    rel = fields(obj, sec, at, size)
    check(unwind.cause(obj.frame(sec, at), image.frame(EXTEND)) == 'equal', 'unwind')
    helpers = {}
    for off, kind, idx, add in rel:
        va = REFS[EXTEND][off]
        if va in LOCATIONS:
            loc = compiled_location(image, build, obj, idx, va)
            continue
        dst = GOT.get(va, va)
        symbol = demangle(obj.symbol(idx))
        check(SYMBOLS[dst] in symbol, f'unexpected symbol {dst} {symbol}')
        if str(va) in helpers:
            check(helpers[str(va)]['symbol'] == symbol, 'same slot, differing names')
        elif dst in image.fdes:
            helpers[str(va)] = helper(image, build, obj, idx, dst)
        else:
            helpers[str(va)] = dict(symbol=symbol, status='import')
    proof = dict(symbol=demangle(name), body_sha256=sha(body), relocations=mask(rel),
                 comparison=bp.compare(body, image.body(EXTEND, size), mask(rel)),
                 frame=frame_summary(obj.frame(sec, at)), location=loc, helpers=helpers)
    return proof, body


def selector(image, fn):
    name, obj, sec, at, size = fn
    code = obj.body(sec, at, size)[0]
    rel = fields(obj, sec, at, size)
    mask_set = {off + i for off, kind, k, add in rel for i in range(4)}
    actual = image.body(SELECT, 2816)
    diffs = [i for i, (s, t) in enumerate(zip(code, actual)) if s != t and i not in mask_set]
    row = dict(size=size, sha256=sha(code), symbol=demangle(name),
               first_nonrelocation_difference=diffs[0] if diffs else None,
               unwind=unwind.cause(obj.frame(sec, at), image.frame(SELECT)),
               relocations=mask(rel))
    return row, code


def candidates(build, fragments):
    return [fn for fn in build.functions if all(x in fn[0] for x in fragments)]


def collect(image, objects):
    proof = dict(target=target_proof(image), builds={})
    negatives = bytearray()
    body = None
    for units in (6, 10, 24, 5):
        build = Build(objects / f'g{units}')
        table = {}
        for addr, fragments, prefix in (
            (0x3c6e0e0, ['from_par_iter', 'UserState'], '<spot_dust_caller::map::L1Map<'),
            (EXTEND, ['par_extend', 'UserState'], '<alloc::vec::Vec<'),
            (0x3ec0620, ['bridge_producer_consumer', 'helper', 'UserState'],
             'rayon::iter::plumbing::bridge_producer_consumer::helper::<'),
            (0x3915260, ['fold_with', 'UserState'], ''),
            (SELECT, ['Dust', 'filter'], '<spot_dust_caller::Dust'),
            (0x46dfb90, ['first_prices'], 'spot_dust_caller::first_prices'),
            (0x434f660, ['5value'], 'spot_dust_caller::value'),
            (0x3ce4890, ['L1Map', 'insert'], '<spot_dust_caller::map::L1Map<usize, u64>>::insert'),
            (0x38ff4b0, ['drop_in_place', 'L1Map'],
             'core::ptr::drop_in_place::<spot_dust_caller::map::L1Map<usize, u64>>'),
            (0x3908620, ['dying_next', 'IntoIter'], '<alloc::collections::btree::map::IntoIter<usize, u64'),
        ):
            samples = set()
            for fn in candidates(build, fragments):
                name, obj, sec, at, size = fn
                if not demangle(name).startswith(prefix):
                    continue
                if addr == SELECT and size > 1000:
                    row, b = selector(image, fn)
                    check('filter' not in table, 'unexpected second filter')
                    row['offset'] = len(negatives)
                    negatives.extend(b)
                    table['filter'] = row
                code, widths = obj.body(sec, at, size)
                n = image.fdes[addr]['end'] - addr
                t = image.body(addr, n)
                equal = n == size and unwind.same_code(code, widths, t) and obj.relaxed(sec, at, code, t)
                samples.add((size, equal))
                if addr == EXTEND and equal and body is None:
                    proof['window'], body = extract(image, build, fn)
                    proof['window']['units'] = units
            table[f'{addr:#x}'] = [list(x) for x in sorted(samples)]
        print('units', units, {k: v for k, v in table.items() if k != 'filter'}, flush=True)
        proof['builds'][str(units)] = table
    check(body is not None, 'no matching parallel collector')
    return proof, body, bytes(negatives)


def expected_fields():
    return [dict(offset=off, type=9 if dst in GOT else 2 if dst in LOCATIONS else 4, addend=-4)
            for off, dst in REFS[EXTEND].items()]


def verify(image, proof, source, negatives):
    check(proof['target'] == target_proof(image), 'target, frame, caller or reference changed')
    window = proof['window']
    check(sha(source) == window['body_sha256'] and len(source) == 765, 'source size or digest')
    check(window['frame'] == frame_summary(image.frame(EXTEND)), 'unwind summary')
    rels = window['relocations']
    check(rels == expected_fields(), 'incorrect relocation fields')
    raw = image.body(EXTEND, len(source))
    result = bp.compare(source, raw, rels)
    check(result == window['comparison'] and result['relocation_qualified'], 'comparison')
    check(result['raw_equal_bytes'] == 701 and result['equal_non_relocation_bytes'] == 693,
          'byte accounting')
    check('rayon::iter::ParallelExtend' in window['symbol'] and
          'indexmap::rayon::map::ParIter' in window['symbol'] and
          'spot_dust_caller::UserState' in window['symbol'], 'unrelated specialization')
    data = window['location']
    loc = location(image, 0x647a740)
    check(all(data[k] == v for k, v in loc.items()), 'panic location')
    check(bytes.fromhex(data['raw']) == bytes(8) + read(image, 0x647a748, 16) and data['type'] == 1,
          'panic data')
    check(set(window['helpers']) == {str(d) for d in REFS[EXTEND].values() if d not in LOCATIONS},
          'missing helper')
    for key, h in window['helpers'].items():
        dst = GOT.get(int(key), int(key))
        check(SYMBOLS[dst] in h['symbol'], 'unexpected helper symbol')
        if dst in image.fdes:
            expected = record(image, dst)
            check(expected['sha256'] == h['target_sha256'] and
                  expected['end'] - dst == h['target_bytes'], 'helper extent or digest')
    # Place only the 18 ELF rel32 fields using the recorded address plan.
    # This checks the plan independently of the mask. The source stays unplaced.
    placed = bytearray(source)
    for field in rels:
        offset = field['offset']
        check(placed[offset:offset + 4] == bytes(4), 'source contains a displacement')
        displacement = REFS[EXTEND][offset] + field['addend'] - (EXTEND + offset)
        struct.pack_into('<i', placed, offset, displacement)
    check(placed == raw, 'placement')
    bad = bytes([source[0] ^ 1]) + source[1:]
    check(not bp.compare(bad, raw, rels)['relocation_qualified'], 'opcode control')
    for i, field in enumerate(rels):
        check(not bp.compare(source, raw, rels[:i] + rels[i+1:])['relocation_qualified'],
              'field omission control')
        changed = bytearray(raw)
        changed[field['offset']] ^= 1
        check(bp.compare(source, changed, rels)['relocation_qualified'], 'masked perturbation')
        try:
            edges(image, EXTEND, changed)
        except ValueError as exc:
            check(str(exc).startswith('displacement'), 'unexpected redirect failure')
        else:
            raise ValueError('undetected redirect')
    print('collector 765 bytes, raw 701, outside 18 ELF fields 693/693, placed 765/765')
    print('unwind equal including 9 call-site entries, panic file/line/column equal')
    print('controls rejected opcode, 18 missing fields and 18 masked redirects')
    cursor = 0
    for units in ('6', '10', '24', '5'):
        table = proof['builds'][units]
        f = table['filter']
        n = f['size']
        check(f['offset'] == cursor and n > 0 and n != 2816, 'filter extent')
        candidate = negatives[cursor:cursor+n]
        check(len(candidate) == n and sha(candidate) == f['sha256'], 'negative candidate')
        check(f['symbol'] == '<spot_dust_caller::Dust>::filter', 'unexpected selector')
        other = image.body(SELECT, 2816)
        skip = {r['offset'] + i for r in f['relocations'] for i in range(4)}
        first = next(i for i, (a, b) in enumerate(zip(candidate, other)) if i not in skip and a != b)
        check(first == f['first_nonrelocation_difference'] and f['unwind'] == 'range', 'negative')
        check(table[hex(SELECT)] == [[n, False]], 'filter credit')
        print(f'filter g{units} compiled={n} target=2816 first nonrelocation difference=+{first:#x}')
        cursor += n
    check(cursor == len(negatives), 'negative length')
    check(proof['builds'][str(window['units'])][hex(EXTEND)] == [[765, True]], 'collector row')


def shard(proof):
    row = dict(id='node115-re004-spot-dust-caller-3d9d790',
               label='Rayon ParallelExtend for spot dust account rows (0x3d9d790)',
               target='node115', component='foundation', dependency='vendored-crates',
               start=EXTEND, end=EXTEND + 765, target_body_sha256=proof['target']['roots'][0]['sha256'],
               source=dict(path=REL + '/body.bin', encoding='binary', offset=0, length=765,
                           body_sha256=proof['window']['body_sha256']),
               source_kind='independent Rust rebuild',
               boundary_basis='Complete #115 .eh_frame FDE and equal-length ThinLTO STT_FUNC with equal unwind',
               evidence=REL + '/proof.json',
               relocations=dict(path=REL + '/proof.json', pointer=['window', 'relocations']))
    return dict(schema_version=1, windows=[row])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--objects', type=Path, help='build.sh output')
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    if args.write and not args.objects:
        ap.error('--write requires --objects')
    image = target()
    path, src, neg = [HERE / filename for filename in ('proof.json', 'body.bin', 'negative.bin')]
    if args.objects:
        data = collect(image, args.objects)
        verify(image, *data)
        if args.write:
            proof, body, negatives = data
            SHARD.parent.mkdir(parents=True, exist_ok=True)
            for dest, obj in ((path, proof), (SHARD, shard(proof))):
                dest.write_text(json.dumps(obj, separators=(',', ':')) + '\n')
            src.write_bytes(body)
            neg.write_bytes(negatives)
    saved = bp.loads_evidence(path.read_bytes()), src.read_bytes(), neg.read_bytes()
    if args.objects:
        check(saved == data, 'fresh build differs from packet')
    else:
        verify(image, *saved)
    check(shard(saved[0]) == bp.loads_evidence(SHARD.read_bytes()), 'shard')


if __name__ == '__main__':
    main()
