"""Rebuild the 32-byte voter row VecDeque conversion for node #115."""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ENTRIES = HERE.parent / 'RE-010-i3917-bridge-deposit-entries'
sys.path.insert(0, str(ENTRIES))
from check import build, calls, digest, load_registry, reject, require, resume, validate, v

RING = 0x3daec70
ERROR, ALLOC, FREE, RESUME = 0x64df498, 0x64df480, 0x64df4a0, 0x63f0a50
GOT = {ERROR: (0x141e264, 'handle_error'), ALLOC: (0x6355830, 'je_malloc'),
       FREE: (0x635de30, 'je_sdallocx')}


def unwind(read, frames, dynamic, start, size, span):
    """Decode only the observed zPLR records, including the indirect personality."""
    item, = [f for f in frames if f['start'] == start]
    f, c, lsda = (item[k] for k in ('fde', 'cie', 'lsda'))
    require(item['end'] == start + size and
            min(r['lsda'] for r in frames if r.get('lsda') and r['lsda'] > lsda) == lsda + span,
            'unwind extents')
    frame, common = read(f, 68), read(c, 32)

    def relative(base, data, offset):
        return base + offset + struct.unpack_from('<i', data, offset)[0]

    require(struct.unpack_from('<II', frame) == (64, f+4-c)
            and relative(f, frame, 8) == start and relative(f, frame, 17) == lsda
            and struct.unpack_from('<IB', frame, 12) == (size, 4), 'FDE pointers')
    require(struct.unpack_from('<II', common) == (28, 0) and common[8:14] == b'\x01zPLR\x00'
            and common[17:19] == b'\x07\x9b' and common[23:25] == b'\x1b\x1b', 'CIE encoding')
    slot = relative(c, common, 19)
    return dict(item, frame=frame.hex(), common=common.hex(), exception=read(lsda, span).hex(),
                slot=slot, personality=int(dynamic[slot], 16))


def compare_unwind(left, right):
    for key, regions in [('frame', [(0, 4), (12, 17), (21, 68)]),
                         ('common', [(0, 19), (23, 32)]),
                         ('exception', [(0, len(left['exception'])//2)])]:
        a, b = bytes.fromhex(left[key]), bytes.fromhex(right[key])
        require(len(a) == len(b) and all(a[i:j] == b[i:j] for i, j in regions), key)


def compare_build(data, node, bounds):
    ns, ps = v.sections(node), v.sections(data)
    nd, pd = v.dynamic(node, ns), v.dynamic(data, ps)
    syms = v.symbols(data, ps)
    nf, pf = v.eh_frame_records(node, ns)[1], v.eh_frame_records(data, ps)[1]
    elf = ELFFile(io.BytesIO(data))
    table = elf.get_section_by_name('.rela.text')
    rels = list(table.iter_relocations())
    symbols = elf.get_section(table['sh_link'])

    def probe(a, n):
        return v.read(data, ps, a, n)

    def target(a, n):
        return v.read(node, ns, a, n)

    def edges(a, tag, suffix):
        return [(pc, h) for pc, h in calls(probe(a, syms[a][1]), a).items()
                if h in syms and tag in syms[h][0] and syms[h][0].endswith(suffix)]

    wrapper, = [a for a, (name, _) in syms.items() if name == 'a368b9d0']
    inserts = edges(wrapper, 'L1Map', '6insert')
    require(len(inserts) == 2 and inserts[0][1] == inserts[1][1], 'two voter insert calls')
    insert = inserts[0][1]
    (tree_site, tree), = edges(insert, 'BTreeMap', '9from_iter')
    (ring_site, addr), = edges(tree, 'SpecFromIter', '9from_iter')
    path = [(0x368b9d0, 0x368c0fe, 0x3cdf6b0), (0x368b9d0, 0x368c187, 0x3cdf6b0),
            (0x3cdf6b0, 0x3cdf84c, 0x388cc70), (0x388cc70, 0x388cc9c, RING)]
    for a, pc, dst in path:
        require(calls(target(a, bounds[a]-a), a)[pc] == dst, 'wrong target call')
    start, length, expected = RING, 623, [ERROR, ALLOC, FREE, FREE, RESUME]
    seen = {}
    require(bounds[start] == start+length and syms[addr][1] == length, 'full extent')
    source, captured = probe(addr, length), target(start, length)
    fields = [r for r in rels if addr <= r['r_offset'] < addr+length]
    rows = []
    for r, dst in zip(fields, expected, strict=True):
        off, kind, add = r['r_offset']-addr, r['r_info_type'], r['r_addend']
        sym = symbols.get_symbol(r['r_info_sym'])
        ptr = addr + off + 4 + struct.unpack_from('<i', source, off)[0]
        row = dict(offset=off, width=4, type=kind, addend=add, symbol=sym.name,
                   probe_va=ptr, target_va=dst)
        require(seen.setdefault(dst, ptr) == ptr, 'inconsistent helper')
        require(add == -4, 'RELA addend')
        if dst in GOT:
            require(kind == 9, 'GOTPCREL')
            impl, tag = GOT[dst]
            require(impl in bounds and nd[dst] == hex(impl) and tag in sym.name
                    and int(pd[ptr], 16) == sym['st_value'], 'GOT destination')
            row.update(target_got=nd[dst], probe_got=pd[ptr])
        else:
            require(kind == 4 and source[off-1] == 0xe8 and sym.name == '_Unwind_Resume', 'resume')
            row.update(target_slot=resume(ELFFile(io.BytesIO(node)), target, dst),
                       probe_slot=resume(elf, probe, ptr))
        rows.append(row)
    result = validate(source, captured, addr, start, rows)
    for i in range(length):
        bad = bytearray(source)
        bad[i] ^= 1
        reject(validate, bad, captured, addr, start, rows)
    for i, row in enumerate(rows):
        reject(validate, source, captured, addr, start, rows[:i]+rows[i+1:])
        bad = bytearray(captured)
        bad[row['offset']] ^= 1
        reject(validate, source, bad, addr, start, rows)
    reject(validate, source[:-1], captured, addr, start, rows)
    record = dict(start=start, end=bounds[start], probe=addr, offset=0,
                  source_sha256=digest(source), target_sha256=digest(captured),
                  comparison=result, relocations=rows)
    span = 16
    left = unwind(target, nf, nd, start, length, span)
    right = unwind(probe, pf, pd, addr, length, span)
    require((left['slot'], left['personality']) == (0x64efa28, 0x5cad7b0)
            and 0x5cad7b0 in bounds and syms[right['personality']][0] == 'rust_eh_personality',
            'personality binding')
    compare_unwind(left, right)
    for field, offset in [('exception', 5), ('frame', 21), ('common', 25)]:
        bad = bytearray.fromhex(right[field])
        bad[offset] ^= 1
        reject(compare_unwind, left, {**right, field: bad.hex()})
    record.update(target_unwind=left, probe_unwind=right)
    print('Identical exception span', span, 'and frame instructions, rejected three corruptions')

    def layout(body):
        data = bytearray(body)
        for r in rows:
            off = r['offset']
            data[off:off+4] = bytes(4)
        return bytes(data)
    matches = [a for a, end in bounds.items() if end-a == length and
               layout(target(a, length)) == layout(source)]
    require(matches == [start], 'unexpected second physical copy')
    print(hex(start), length, result['raw_equal_bytes'], 'raw equal, five RELA, unique FDE layout')
    probe_path = [(wrapper, pc, h) for pc, h in inserts] + [(insert, tree_site, tree), (tree, ring_site, addr)]
    return source, dict(target_sha256=v.SHA, node_path=path, probe_path=probe_path,
                        functions={hex(start): record})


def compile_probe(directory, node, bounds):
    build(directory)
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--locked', '--offline', '-j3',
                    '--manifest-path', str(directory/'probe/Cargo.toml'), '--target-dir',
                    str(directory/'target'), '--', '-C', 'link-arg=-Wl,--emit-relocs',
                    '-C', 'codegen-units=2'], check=True)
    return compare_build((directory/'target/release/signature_pair_probe').read_bytes(), node, bounds)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    node = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(node) == v.SHA, 'target digest')
    bounds = {f['start']: f['end'] for f in v.eh_frame_records(node, v.sections(node))[1]}
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        first = compile_probe(Path(tmp)/'a', node, bounds)
        require(first == compile_probe(Path(tmp)/'b', node, bounds), 'build drift')
    blob, records = first
    for file, content in [('vector.bin', blob), ('vector.json', (json.dumps(records, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/file).write_bytes(content)
        require((HERE/file).read_bytes() == content, 'packet drift')
    print('Two identical builds. All flips, field omissions, redirects and truncations rejected.')


if __name__ == '__main__':
    main()
