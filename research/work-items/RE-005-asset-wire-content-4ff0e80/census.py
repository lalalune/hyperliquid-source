"""RE-005 #3912. Follow OrderWireSerde.a and compare its AssetWire Content writers."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct
import tempfile

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit('assertions required')
ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
PACKETS = Path('research/work-items')
REL = 'research/work-items/RE-005-asset-wire-content-4ff0e80'
WINDOW_PREFIX = 'node115-aw-assetwire-content-'
C = runpy.run_path(str(PACKETS/'RE-005-i3912-pretty-vote-variants/census.py'))
M = runpy.run_path(str(PACKETS/'RE-005-i3912-multisig-owned-rmp/check.py'))
R, U, D = C['R'], M['U'], M['D']
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

SIZES = {0x4ff0e80: 294, 0x4fef040: 321, 0x50ae5f0: 294, 0x50ada00: 321}
PAIRS = {0x50ae5f0: 0x4ff0e80, 0x50ada00: 0x4fef040}
LABELS = {a: 'Serde Content SerializeStruct::serialize_field AssetWire ' +
          ('VoteGlobalAction I, reuse of '+hex(PAIRS[a])+' with all destinations equal'
           if a in PAIRS else 'OrderWireSerde and Cancel') for a in SIZES}
ORDER = {0x4ff0e80: (0x5179660, 263, 217, 248), 0x4fef040: (0x51789b0, 293, 247, 273)}
CANCEL = {0x4ff0e80: (0x51a3f00, 99, 46, 84), 0x4fef040: (0x51a46e0, 107, 51, 85)}
VOTES = {0x50ae5f0: ((0x53affb0, 0x53bf840), 3886, (3765, 3772, 3869, 3907)),
         0x50ada00: ((0x53b7790, 0x53ba900), 4238, (4071, 4078, 4218, 4257))}
DEST = (0x91bfe2, 0x64df480, 0x64e5f98, 0x64df490, 0x50f0be0, 0x64df4c0,
        0x50f0be0, 0x63f0a50, 0x64df4c0)
GOT = {0x64df480: (0x6355830, '_rjem_malloc'), 0x64e5f98: (0x43bc0c0, 'grow_one'),
       0x64df490: (0x141e251, 'handle_alloc_error'), 0x64df4c0: (0x1680cab, 'panic_in_cleanup')}


def call(im, parent, off, dest):
    assert off+5 <= len(im.body(parent)) and im.body(parent)[off] == 0xe8
    assert im.operand(parent, off+1) == dest


def literal(im, parent, off, value):
    assert im.body(parent)[off] in (0x48, 0x4c) and im.body(parent)[off+1] == 0x8d
    assert im.at(im.operand(parent, off+3), len(value)) == value


def routes(im, fs):
    selected, callers = {}, {}
    for a, (order, pos, type_off, key_off) in ORDER.items():
        (sym, fn), = [(s, fn) for s, fn in fs.items()
                      if '..Order$GT$9serialize' in s and C['qualified'](fn, im.body(order))]
        fields = {r['offset']: w for r, w in fn[2]}
        for off, key in [(type_off, b'OrderWireSerde'), (key_off, b'a')]:
            assert fields[off] == ('bytes', key.hex()) and R.refers(im, order, off, fields[off])
        kind, child = fields[pos]
        assert kind == 'symbol' and 'SerializeStruct$GT$15serialize_field' in child
        call(im, order, pos-1, a)
        selected[a] = child
        cancel, site, header, key = CANCEL[a]
        literal(im, cancel, header, b'Cancel')
        literal(im, cancel, key, b'a')
        call(im, cancel, site, a)
        callers[a] = [order+pos-1, cancel+site]
        print(hex(order), len(fn[1]), R.short(sym).split('..')[-1],
              'field', pos, hex(a), 'Cancel', hex(cancel+site))
    for a, (parents, pos, offsets) in VOTES.items():
        callers[a] = []
        for parent in parents:
            for off, key in zip(offsets, (b'VoteGlobalAction', b'I', b'a', b'i'), strict=True):
                literal(im, parent, off, key)
            call(im, parent, pos, a)
            callers[a].append(parent+pos)
        selected[a] = selected[PAIRS[a]]
    return selected, callers


def bindings(im, fs, exe, linked, relative, a, fields):
    out = []
    for (r, (k, v)), dest in zip(fields, DEST, strict=True):
        off = r['offset']
        assert r['addend'] == -4 and r['width'] == 4 and im.operand(a, off) == dest
        op = dict(offset=off, destination=dest)
        out.append(op)
        if k == 'bytes':
            assert r['kind'] == 2 and bytes.fromhex(v) == b'AssetWire' and R.refers(im, a, off, (k, v))
            assert not R.refers(im, a, off, ('bytes', b'Assetwire'.hex()))
            op['literal'] = 'AssetWire'
            continue
        assert k == 'symbol'
        op['symbol'] = R.short(v)
        if dest in GOT:
            t, label = GOT[dest]
            assert r['kind'] == 9 and relative[dest] == t and label in v
            op['pointee'] = t
            if label == '_rjem_malloc':
                continue
            if label == 'grow_one':
                addr, n = linked[v]
                assert n == len(im.body(t)) == 100
                start, = ELFFile(io.BytesIO(exe)).address_offsets(addr, n)
                grow = exe[start:start+n]
                assert grow[44:50] == bytes.fromhex('41b950000000')
                assert grow[53] == 0xe8 and grow[94:96] == b'\xff\x15'
                assert all(grow[i] == im.body(t)[i] for i in range(n)
                           if i not in range(54, 58) and i not in range(96, 100))
                op['growth_fixed_bytes'] = 92
                continue
        else:
            assert r['kind'] == 4
            if dest == 0x63f0a50:
                assert v == '_Unwind_Resume'
                continue
            assert 'drop_in_place' in v and 'Content' in v
            t = dest
        assert C['qualified'](fs[v], im.body(t))
        op['object_sha256'] = digest(fs[v][1])
    return out


def cleanup(lsda, size, refs):
    # DW_EH_PE_omit LPStart. Indirect pcrel sdata4 types. ULEB128 call sites.
    assert lsda[:5] == bytes.fromhex('ff9b21011d')
    stream = iter(lsda[5:34])
    def number():
        n = next(stream)
        if n < 128:
            return n
        hi = next(stream)
        assert hi < 128
        return (hi << 7) | (n & 127)
    sites = [[number() for _ in range(4)] for _ in range(5)]
    assert next(stream, None) is None
    assert all(lo+length <= size and pad < size for lo, length, pad, _ in sites)
    # The grow failure drops the pending field and the allocation failure
    # drops the inner Content. Panics in either drop have action index 1.
    call_offsets = [r['offset'] - (2 if r['kind'] == 9 else 1) for r, _ in refs]
    for index, (lo, length, pad, action) in enumerate(sites):
        call_index = [2, 3, 4, 6, 7][index]
        assert lo <= call_offsets[call_index] < lo+length
        if index < 2:
            assert pad == (250 if size == 294 else 275) + 19*index and action == 0
        elif index < 4:
            assert pad != 0 and action == 1
        else:
            assert pad == action == 0
    return sites


def measure(folder, im, frames, relative):
    exe, linked, fs = C['load'](folder/'build')
    names, sites = routes(im, fs)
    records, bodies, primary = [], b'', {}
    for a, size in SIZES.items():
        name = names[a]
        path, code, refs = fs[name]
        target = im.body(a)
        assert im.ends[a] == a+size and linked[name][1] == len(code) == size
        (_, raw, _, cie, cfi, lsda), = [row for row in U.object_frames(M['OBJ'].Object(path.read_bytes()), {size})
                                        if row[0] == name]
        assert raw == code and len(lsda) == 40
        assert U.compare(frames.get(a), frames.read, cie, cfi, lsda) == 0
        rels = [f for f, _ in refs]
        result = compare(code, target, rels)
        assert result['relocation_qualified'] and result['non_relocation_bytes'] == size-36
        ops = bindings(im, fs, exe, linked, relative, a, refs)
        if a in PAIRS:
            base = primary[PAIRS[a]]
            assert base['operands'] == ops and base['relocations'] == rels
            offset = base['source_offset']
            assert bodies[offset:offset+size] == code
        else:
            offset = len(bodies)
            bodies += code
        row = dict(start=a, end=a+size, symbol=R.short(name), source_offset=offset,
                   key=LABELS[a], source_body_sha256=digest(code), target_sha256=digest(target),
                   calls=sites[a], cleanup=cleanup(lsda, size, refs), relocations=rels, operands=ops, comparison=result,
                   cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex())
        records.append(row)
        primary[a] = row
        fixed = set(range(size)) - {op['offset']+j for op in ops for j in range(4)}
        def valid(b):
            return (len(b) == size and all(b[i] == code[i] for i in fixed)
                    and all(a+o['offset']+4+struct.unpack_from('<i', b, o['offset'])[0] == o['destination']
                            for o in ops))
        assert valid(target) and not valid(target+b'\0') and not valid(target[:-1])
        for i in range(size):
            assert not valid(target[:i]+bytes([target[i]^1])+target[i+1:])
        print(hex(a), size, 'source', offset, 'raw', result['raw_equal_bytes'], 'fixed', len(fixed),
              'LSDA', len(lsda), 'sites', *(hex(x) for x in sites[a]))
    assert len(bodies) == 615 and len(set(names.values())) == 2
    return records, bodies


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dirs', nargs=3, type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    assert len({p.resolve() for p in args.dirs}) == 3
    im = R.Image(R.NODE.read_bytes())
    print(R.SHA)
    frames = U.Frames(D.read_target(D.NODE.read_bytes()))
    relative = C['dynamics'](im)
    with R.NODE.open('rb') as f:
        elf = ELFFile(f)
        rel, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations() if r['r_offset'] == 0x64ee178]
        assert im.operand(0x63f0a50, 2) == rel['r_offset'] and rel['r_info_type'] == 7
        assert elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name == '_Unwind_Resume'
    records, code = measure(args.dirs[0], im, frames, relative)
    assert (records, code) == measure(args.dirs[1], im, frames, relative)
    _, _, ctrl = C['load'](args.dirs[2]/'build')
    lengths = sorted(len(fn[1]) for n, fn in ctrl.items() if '..Order$GT$9serialize' in n)
    assert lengths and not {994, 1197}.intersection(lengths)
    print('Bare u32 Order extents', lengths, 'rejected. Two source bodies, four distinct target FDEs.')
    print('Bounds, every single-byte XOR-1, literal case, frame and destination checks passed.')
    doc = dict(target_sha256=R.SHA, records=records, control=lengths)
    for n, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', code)]:
        if args.write:
            (HERE/n).write_bytes(data)
        assert (HERE/n).read_bytes() == data
    if args.register:
        register()


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    windows = []
    for i, (row, start) in enumerate(zip(records, SIZES, strict=True)):
        size, key = SIZES[start], LABELS[start]
        require(row['start'] == start and row['end'] == start+size and row['key'] == key, 'scope')
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='foundation', dependency='vendored-crates',
            target='node115', start=start, end=start+size, target_body_sha256=row['target_sha256'],
            label=key,
            boundary_basis='Whole .text FDE with matching linked symbol extent, CIE/CFI and 40-byte LSDA',
            source_kind='Rust serde Content generic from RE-010 harness',
            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            evidence=proof, relocations=dict(path=proof, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, proof: census_sha})


# Shard adapter from RE-005-outcome-eq-4e0a200.
def register():
    require(HERE == ROOT/REL, 'packet path')
    records = json.loads((HERE/'census.json').read_bytes())['records']
    shard_path = ROOT/'research/byte-windows/dep-vendored-crates-06.json'
    index = ROOT/'research/byte-windows.json'
    # Use the existing registrar with the owning shard as its inline list.
    # First check overlaps against the complete live index.
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in records:
                require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    shard = json.loads(shard_path.read_bytes())
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        scratch = Path(tmp)
        folder = scratch/REL
        folder.mkdir(parents=True)
        for name in ('census.py', 'census.json', 'bodies.bin'):
            (folder/name).symlink_to(HERE/name)
        path = scratch/'research/byte-windows.json'
        path.write_text(json.dumps(dict(shard, evidence_sha256={}), sort_keys=True))
        previous = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = previous
        result = json.loads(path.read_bytes())
    shard['windows'] = result['windows']
    shard_path.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads(index.read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
