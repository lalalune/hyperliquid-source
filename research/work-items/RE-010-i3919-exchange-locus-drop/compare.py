"""RE-010. Verify the eight Locus destructors from complete STT_FUNC and .eh_frame records."""
import argparse
import bisect
import json
from pathlib import Path
import re
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
sys.path.insert(0, 'research/work-items/RE-010-i3919-exchange-bin-visitors')
from check import SHA, census, require, sha, unwind

HERE = Path(__file__).resolve().parent
STARTS = [0x18a9570, 0x1db6da0, 0x2ac4810, 0x2ca7bc0, 0x2e03b20, 0x487d520, 0x56410d0, 0x5a58ba0]
GOT = {0x64df4a0: (0x635de30, '_rjem_sdallocx'), 0x64df4c0: (0x1680cab, 'panic_in_cleanup'),
       0x64df520: (0x1681da0, 'panic_const_add_overflow')}
LOC = {0x64459b0: (2489, 9), 0x6445938: (169, 43), 0x649e8b8: (2489, 9), 0x649ea60: (169, 43)}
SUFFIX = b'hashbrown-0.15.2/src/raw/mod.rs'


def incoming(t):
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    a, off, n, _ = t.sec['.text']
    code = t.raw[off:off+n]
    sites = []
    for m in re.finditer(b'[\xe8\xe9]', code):
        i = m.start()
        if i+5 > n:
            continue
        pc = a+i
        dest = pc+5+struct.unpack_from('<i', code, i+1)[0]
        if dest not in STARTS:
            continue
        root = t.starts[bisect.bisect_right(t.starts, pc)-1]
        end = t.fde[root]
        ins = list(cs.disasm_lite(t.read(root, end-root), root))
        require(ins[-1][0]+ins[-1][1] == end, 'incomplete caller')
        (hit,) = [op for pos, size, op, arg in ins if pos == pc and size == 5 and arg == hex(dest)]
        require(hit in ('call', 'jmp'), 'transfer')
        sites.append([root, end, pc, hit, dest])
    require(len(sites) == 45 and sorted({r[-1] for r in sites}) == STARTS, 'xref count')
    return sites


def find(directory):
    units = {p: census.Obj(p) for p in sorted(directory.glob('lib.probe.*.rcgu.o'))}
    root, = [(p, obj, f) for p, obj in units.items() for f in obj.funcs
             if 'drop_in_place' in f[0] and 'probe..State' in f[0]]
    return units, root


def check_location(units, sym, dest, t):
    obj, symbol = next((obj, s) for obj in units.values() if obj.st
                       for s in obj.st.iter_symbols() if s.name == sym.name and obj.referent(s, 0))
    sec, start, length = obj.referent(symbol, 0)
    require(length == 24 and start == 0, 'Location extent')
    k, ref, add = obj.relocs[sec][0]
    idx, pos, _ = obj.referent(ref, add)
    ptr, size, line, col = struct.unpack('<QQII', obj.bytes(sec))
    size2, line2, col2 = struct.unpack('<QII', t.read(dest+8, 16))
    require(k == 1 and not ptr and (line, col) == LOC[dest] == (line2, col2), 'Location fields')
    source = obj.bytes(idx)[pos:pos+size]
    target = t.read(t.rel[dest], size2)
    require(source.endswith(SUFFIX) and target.endswith(SUFFIX), 'Location suffix')
    return [dest, t.rel[dest], size2, line, col, source == target]


def replay(directory, t, im):
    units, (p, obj, f) = find(directory/'both')
    _, (_, _, control) = find(directory/'single')
    name, raw, rels, sec, off = f
    require((len(raw), len(rels), len(control[1])) == (1379, 42, 1299), 'profile control')
    masks = census.rows_for(f)
    peers = [a for a in t.bylen[len(raw)] if census.byte_progress.compare(
        raw, t.read(a, len(raw)), masks)['relocation_qualified']]
    require(sorted(peers) == STARTS, 'fixed census')
    frame = unwind.Object(p.read_bytes()).frame(sec, off)
    rows, locations, helpers = [], {}, {}
    for a in STARTS:
        end = a+len(raw)
        require(t.fde[a] == im.fdes[a]['end'] == end, 'FDE')
        require(unwind.cause(frame, im.frame(a)) == 'equal', 'unwind')
        target = t.read(a, len(raw))
        score = census.byte_progress.compare(raw, target, masks)
        placed, bindings, sites = bytearray(raw), {}, []
        for x, k, sym, add in rels:
            require(add == -4 and raw[x:x+4] == bytes(4), 'RELA')
            label = (sym.name or obj.sections[sym['st_shndx']].name).removeprefix('.text.')
            dest = a+x+4+struct.unpack_from('<i', target, x)[0]
            require(bindings.setdefault(label, dest) == dest, 'repeated symbol')
            sites.append(dest)
            if k == 9:
                impl, marker = GOT[dest]
                require(raw[x-2:x] == bytes.fromhex('ff25' if x == 0x34e else 'ff15') and marker in label and t.rel[dest] == impl, f'GOT {a:x} {x:x} {dest:x} {label} {raw[x-2:x].hex()}')
            elif k == 2:
                require(dest in LOC and raw[x-2:x] == bytes.fromhex('8d3d'), 'Location reference')
                if hex(dest) not in locations:
                    locations[hex(dest)] = check_location(units, sym, dest, t)
                require(LOC[dest] == ((2489, 9) if x in (0x394, 0x3ac) else (169, 43)), 'Location agreement')
            else:
                require(k == 4 and raw[x-1] == 0xe8, 'call')
                if label == '_Unwind_Resume':
                    require(dest == 0x63f0a50, 'resume')
                else:
                    (other, child), = [(unit, fn) for unit in units.values() for fn in unit.funcs if fn[0] == label]
                    if other is obj:
                        require(obj.referent(sym, 0)[:2] == child[3:5], 'local callee')
                    else:
                        require(sym['st_shndx'] == 'SHN_UNDEF', 'external definition')
                    size = t.fde[dest]-dest
                    gaps = None
                    if size == len(child[1]):
                        check = census.byte_progress.compare(child[1], t.read(dest, size), census.rows_for(child))
                        gaps = check['non_relocation_difference_offsets']
                    helpers[hex(dest)] = [label, size, len(child[1]), sha(child[1]), gaps]
            delta = dest-a-x-4
            struct.pack_into('<i', placed, x, delta)
            require(struct.pack('<i', delta+1) != target[x:x+4], 'shifted destination')
        require(placed == target and placed != t.read(a+1, len(raw)), 'placement')
        for j in range(len(raw)):
            placed[j] ^= 1
            require(placed != target, 'mutation')
            placed[j] ^= 1
        rows.append(dict(start=a, end=end, component='exchange', dependency=None, offset=0,
                         symbol='Locus destructor with uaR set values, exchange state', compiled=name,
                         body_sha256=sha(raw), target_body_sha256=sha(target), raw_equal_bytes=score['raw_equal_bytes'],
                         relocations=masks, destinations=sites, fde=im.fdes[a]['fde'], cie=frame['cie'].hex(),
                         cfa=frame['cfa'].hex(), lsda=frame['lsda'].hex(), personality=frame['personality'],
                         sites=frame['sites']))
    return dict(target_sha256=SHA, windows=rows, windows_total=len(rows), helpers=helpers,
                locations=locations, control_sha256=sha(control[1]), bytes_total=len(rows)*len(raw),
                raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows)), raw


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(not args.dirs[0].samefile(args.dirs[1]), 'duplicate build')
    t, im = census.Target(), unwind.load_target()
    require(sha(t.raw) == sha(im.data) == SHA, 'digest')
    doc, raw = replay(args.dirs[0], t, im)
    require((doc, raw) == replay(args.dirs[1], t, im), 'two builds')
    doc['callers'] = incoming(t)
    print('RE-010 #3919 Linux x86-64 node #115', SHA)
    for r in doc['windows']:
        print(hex(r['start']), hex(r['end']), r['raw_equal_bytes'], 'raw, 42 RELA, unwind equal, LSDA', len(r['lsda'])//2)
    print(doc['raw_equal_bytes'], '/', doc['bytes_total'], 'raw, 1379 distinct, shifts and byte flips rejected')
    print('Without outer iterator root 1299. Locations', list(doc['locations'].values()))
    for root, end, site, op, dest in doc['callers']:
        print(hex(root), hex(end), hex(site), op, hex(dest))
    for file, blob in [('census.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()), ('bodies.bin', raw)]:
        if args.write:
            (HERE/file).write_bytes(blob)
        require((HERE/file).read_bytes() == blob, file)
    census.HERE = HERE
    census.verify()


if __name__ == '__main__':
    main()
