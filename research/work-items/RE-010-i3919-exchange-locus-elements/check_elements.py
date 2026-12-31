"""Trace paired Locus fields down both paths in the ELF and in post-ThinLTO objects."""
import argparse
import io
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-010-i3919-exchange-bin-visitors')
from check import SHA, census, require, sha, unwind

HERE = Path(__file__).resolve().parent
COPY = 0x64df508
# Parent, sequence call, map call, element, decoder. All addresses are ELF VAs.
FIELDS = {
    'BolePool': [
        (0x1ac8460, 0x1acc65e, 0x1ac9867, 0x18bd1f0, 0x1b1c130),
        (0x332c430, 0x333060e, 0x332d355, 0x3042a30, 0x3309630),
        (0x49abeb0, 0x49b00ae, 0x49ad2b7, 0x488f480, 0x495bae0)],
    'ExchangeCounters': [
        (0x1ac8460, 0x1acc7d2, 0x1ac976f, 0x18b92a0, 0x1bfd160),
        (0x332c430, 0x3330782, 0x332d25d, 0x30426a0, 0x32a1740),
        (0x49abeb0, 0x49b0222, 0x49ad1bf, 0x488f200, 0x4b9c390)],
}


# Pool, next_element, BucketLimits decoder. Four limits in declaration order.
LIMITS = [
    (0x1b1c130, 0x18bc680, 0x19f8210),
    (0x3309630, 0x3042d20, 0x3294480),
    (0x495bae0, 0x488fec0, 0x4ae1940),
]
DEFAULTS = [(50000, 86400000), (10, 60000), (100, 60000), (10, 60000)]


def limit_calls(t, root, element, decoder):
    require(t.fde[root] == root + 16670 and t.fde[decoder] == decoder + 4578, 'pool or limit extent')
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm_lite(t.read(root, 16670), root))
    require(ins[-1][0]+ins[-1][1] == t.fde[root], 'short pool disassembly')
    calls = [[pc for pc, n, op, arg in ins if n == 5 and op == 'call' and arg == hex(addr)]
             for addr in (element, decoder)]
    require([[pc-root for pc in pcs] for pcs in calls] ==
            [[0x2b1b, 0x2b6f, 0x2c32, 0x2c86], [0x4f0, 0x7ff, 0x932, 0xb9d]], 'pool paths')
    ops = {pc: (op, arg) for pc, n, op, arg in ins}
    for pc, (count, millis) in zip(calls[0], DEFAULTS, strict=True):
        for off, op, arg in [(11, 'cmp', 'r12b, 9'), (29, 'test', 'rax, rax'),
                             (32, 'mov', 'ecx, '+hex(count)), (37, 'cmovne', 'rcx, qword ptr [rsp + 0x88]'),
                             (54, 'mov', 'ecx, '+hex(millis)), (59, 'cmovne', 'rcx, rax')]:
            require(ops[pc+off] == (op, arg), 'limit fallback at '+hex(pc+off))
    return calls


def native(t):
    elf = ELFFile(io.BytesIO(t.raw))
    rels = elf.get_section_by_name('.rela.dyn')
    syms = elf.get_section(rels['sh_link'])
    r, = [r for r in rels.iter_relocations() if r['r_offset'] == COPY]
    require(r['r_info_type'] == 6 and r['r_addend'] == 0 and
            syms.get_symbol(r['r_info_sym']).name == 'memcpy', 'GLOB_DAT')
    calls = {}
    for start, size in [(0x1ac8460, 23802), (0x332c430, 23645), (0x49abeb0, 23802)]:
        end = t.fde[start]
        require(end == start + size, 'Locus extent')
        ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm_lite(t.read(start, end-start), start))
        require(ins[-1][0] + ins[-1][1] == end, 'short disassembly')
        calls[start] = [(pc, int(arg, 16)) for pc, n, op, arg in ins
                        if op == 'call' and n == 5 and arg.startswith('0x')]
    for pairs in FIELDS.values():
        for root, seq, direct, element, child in pairs:
            require([pc for pc, dst in calls[root] if dst == element] == [seq], 'seq edge')
            require([pc for pc, dst in calls[root] if dst == child] == [direct], 'map edge')
            require(t.fde[child] > child, 'child FDE')


def units(directory):
    selected = {}
    paths = sorted((directory/'x86_64-unknown-linux-gnu/release/deps').glob(
        'fam_a_decode_bin-*.fam_a_decode-*.rcgu.o.rcgu.o'))
    for path in paths:
        data = path.read_bytes()
        if b'8BolePool' not in data and b'16ExchangeCounters' not in data and b'12BucketLimits' not in data:
            continue
        obj = census.Obj(path)
        for fn in obj.funcs:
            key = fn[0]
            if '9rmp_serde' not in key:
                continue
            for field in ('Locus', 'BucketLimits', *FIELDS):
                if str(len(field))+field not in key or 'LocusMisc' in key:
                    continue
                for op in ('9any_inner', '12next_elementN'):
                    if op in key:
                        selected.setdefault((field, op), []).append((path, obj, fn))
    return selected


def edges(src, dst, count=1):
    path, obj, fn = src
    other, _, callee = dst
    offsets = []
    for x, k, sym, add in fn[2]:
        if (sym.name or obj.sections[sym['st_shndx']].name).removeprefix('.text.') != callee[0]:
            continue
        require(k == 4 and add == -4 and fn[1][x-1] == 0xe8, 'direct call')
        if path == other:
            require(obj.referent(sym, 0)[:2] == callee[3:5], 'defined symbol')
        else:
            require(sym['st_shndx'] == 'SHN_UNDEF', 'cross-CGU symbol')
        offsets.append(x)
    require(len(offsets) == count, 'compiler edge count')
    return offsets


def replay(directory, t, image):
    defs = units(directory)
    root, = defs['Locus', '9any_inner']
    rows, controls, detail, pool = [], [], {}, bytearray()
    fields = dict(FIELDS)
    fields['BucketLimits'] = [(a, *limit_calls(t, a, b, c), b, c) for a, b, c in LIMITS]
    for field, pairs in fields.items():
        seq, = defs[field, '12next_elementN']
        child, = defs[field, '9any_inner']
        (path, _, fn) = seq
        name, raw, rels, sec, off = fn
        limit = field == 'BucketLimits'
        parent, = defs['BolePool', '9any_inner'] if limit else [root]
        count = 4 if limit else 1
        x, = edges(seq, child)
        offsets = [edges(parent, seq, count), edges(parent, child, count), x]
        require(len(rels) == (1 if limit else 2) and raw[x:x+4] == bytes(4), 'call placeholder')
        if limit:
            require(x == 29 and len(raw) == 116, 'limit call position')
            # The existing foundation packet rebuilt the child independently.
            require(sha(child[2][1]) == 'df16654a132c4c2836881e4bfae671cb482ee6a3b94910b9c05287471f5b70af',
                    'BucketLimits child body')
        else:
            y, kind, sym, add = rels[1]
            require(kind == 9 and sym.name == 'memcpy' and add == -4, 'copy')
            require(raw[y:y+4] == bytes(4) and raw[y-2:y] == b'\xff\x15', 'copy placeholder')
        frame = unwind.Object(path.read_bytes()).frame(sec, off)
        masks = census.rows_for(fn)
        peers = [a for a in t.bylen[len(raw)] if census.byte_progress.compare(
            raw, t.read(a, len(raw)), masks)['relocation_qualified']]
        require(sorted(peers) == [p[3] for p in pairs], 'fixed-byte census')
        detail[field] = dict(native=pairs, compiler_offsets=offsets, equal_fixed=peers,
                             child_symbol=child[2][0], child_length=len(child[2][1]),
                             child_sha256=sha(child[2][1]), child_native=t.fde[pairs[0][4]]-pairs[0][4])
        for _, _, _, pc, dest in pairs:
            end = pc + len(raw)
            require(t.fde[pc] == end == image.fdes[pc]['end'] and pc in peers, 'body')
            require(t.fde[dest]-dest == detail[field]['child_native'], 'decoder size')
            require(unwind.cause(frame, image.frame(pc)) == 'equal', 'unwind')
            target = t.read(pc, len(raw))
            score = census.byte_progress.compare(raw, target, masks)
            placed = bytearray(raw)
            placements = [(x, dest)] if limit else [(x, dest), (y, COPY)]
            for i, addr in placements:
                struct.pack_into('<i', placed, i, addr-pc-i-4)
                require(struct.pack('<i', addr+1-pc-i-4) != target[i:i+4], 'shift')
            require(placed == target and placed != t.read(pc+1, len(raw)), 'placement')
            for other in (pair[4] for pair in pairs if pair[4] != dest):
                require(struct.pack('<i', other-pc-x-4) != target[x:x+4], 'swapped twin')
            for i in range(len(raw)):
                placed[i] ^= 1
                require(placed != target, 'mutation')
                placed[i] ^= 1
            results = controls if field == 'BolePool' else rows
            results.append(dict(start=pc, end=end, component='exchange', dependency='vendored-crates',
                             symbol='serde_core 1.0.229 SeqAccess::next_element<'+field+'>, rmp-serde 1.3.0',
                             compiled=name, offset=len(pool), body_sha256=sha(raw),
                             target_body_sha256=sha(target), raw_equal_bytes=score['raw_equal_bytes'],
                             relocations=masks, destinations=[addr for _, addr in placements], fde=image.fdes[pc]['fde'],
                             cie=frame['cie'].hex(), cfa=frame['cfa'].hex(),
                             lsda=(frame['lsda'] or b'').hex()))
        pool.extend(raw)
    rows.sort(key=lambda r: r['start'])
    return dict(target_sha256=SHA, windows=rows, controls=controls, defaults=DEFAULTS, windows_total=len(rows), fields=detail,
                root_symbol=root[2][0], root_length=len(root[2][1]), root_sha256=sha(root[2][1]),
                raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows),
                bytes_total=sum(r['end']-r['start'] for r in rows), crate='fam_a_decode'), bytes(pool)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(not args.dirs[0].samefile(args.dirs[1]), 'duplicate build directory')
    t, im = census.Target(), unwind.load_target()
    require(sha(t.raw) == sha(im.data) == SHA, 'identity')
    native(t)
    doc, data = replay(args.dirs[0], t, im)
    require((doc, data) == replay(args.dirs[1], t, im), 'two-build disagreement')
    print('RE-010 #3919 Linux x86-64 node #115', SHA)
    print('Distinct Rust bodies', len(data), 'bytes. Locus extent', doc['root_length'], 'vs 23802, 23645, 23802')
    for field, meta in doc['fields'].items():
        print(field, 'child extent', meta['child_length'], 'vs', meta['child_native'],
              'fixed peers', [hex(a) for a in meta['equal_fixed']])
        for row in meta['native']:
            print('  parent, sequence, map, element, child',
                  *([hex(pc) for pc in item] if isinstance(item, list) else hex(item) for item in row))
    print('Limit defaults (count, milliseconds)', DEFAULTS)
    for r in doc['windows'] + doc['controls']:
        print(hex(r['start']), hex(r['end']), r['raw_equal_bytes'], 'raw,', len(r['relocations']), 'RELA, placement and unwind equal',
              'control' if r in doc['controls'] else 'new')
    print(doc['raw_equal_bytes'], '/', doc['bytes_total'], 'raw, shifts, swapped callees and byte flips rejected')
    for file, blob in [('census.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()), ('bodies.bin', data)]:
        if args.write:
            (HERE/file).write_bytes(blob)
        require((HERE/file).read_bytes() == blob, file)
    census.HERE = HERE
    census.verify()
    if args.register:
        census.register()


if __name__ == '__main__':
    main()
