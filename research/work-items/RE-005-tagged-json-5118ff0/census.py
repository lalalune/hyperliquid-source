"""RE-005 #3912. Follow Q, hhh, u and setFundingMultipliers through the JSON writers."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-tagged-json-5118ff0'
spec = importlib.util.spec_from_file_location(
    'pretty_votes', ROOT/'research/work-items/RE-005-i3912-pretty-vote-variants/census.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

R = C.R
WINDOW_PREFIX = 'node115-aw-tagged-json-votes-'
VOTES = {
    0x53c0fbf: (0x5118ac0, 821, 'Q', None),
    0x53c1e9a: (0x5118ff0, 1117, 'hhh', None),
    0x53c1641: (0x5121ef0, 1071, 'u', 0x5012860),
}
SITES = {k: v for k, v in VOTES.items() if v[0] != 0x5118ac0}
HIP = {0x519e1b7: (0x5121ef0, 1071, 'setFundingMultipliers', 0x5012860)}
OTHER = {0x53c017a: (0x5118ac0, 821, 'nnn', None),
         0x53c086f: (0x51215f0, 1037, 'jj', None)}
DIRECT = dict(C.DIRECT, serialize_entry=0x5098b20)


def collector(im, relative, funcs, name):
    """Compare calls in order. The two collectors themselves differ in length."""
    start = 0x5012860
    insns = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(im.body(start), start))
    require(insns[-1].address + insns[-1].size == im.ends[start], 'collector end')
    sites = [i for i in insns if i.mnemonic == 'call']
    calls = [(f, w) for f, w in funcs[name][2] if w[0] == 'symbol']
    require(len(calls) == len(sites) == 30, 'collector calls')
    result = []
    for i, (f, (_, symbol)) in zip(sites, calls, strict=True):
        dest = im.operand(i.address, i.size - 4)
        require(f['width'] == 4 and f['addend'] == -4, 'collector field')
        row = dict(site=i.address, source_offset=f['offset'], destination=dest, symbol=R.short(symbol))
        if f['kind'] == 9:
            slot, = [slot for label, slot in C.SLOTS.items() if symbol.endswith(label)]
            require(dest == slot and i.bytes[:2] == b'\xff\x15', 'collector slot')
            if symbol == 'memcpy':
                result.append(row)
                continue
            dest = relative[slot]
            row['pointee'] = dest
        else:
            label = {0x5137a30: 'Iterator$GT$4next', 0x50a3510: 'format_escaped_str_contents',
                     0x5963a10: 'do_reserve_and_handle'}[dest]
            require(f['kind'] == 4 and i.bytes[0] == 0xe8 and label in symbol, 'collector direct')
        target = im.body(dest)
        fn = funcs[symbol]
        row.update(source_bytes=len(fn[1]), target_bytes=len(target),
                   source_sha256=digest(fn[1]), target_sha256=digest(target),
                   qualified=C.qualified(fn, target))
        require(row['qualified'], 'nested callee differs')
        result.append(row)
    return result


# Operand and registration checks adapted from the MIT pretty-vote-variants packet.
def bindings(im, relative, funcs, name, start, nested):
    obj, code, fields = funcs[name]
    out = []
    for f, (kind, arg) in fields:
        off = f['offset']
        require(f['width'] == 4 and f['addend'] == -4 and code[off:off+4] == bytes(4), 'field')
        addr = im.operand(start, off)
        row = dict(destination=addr, offset=off)
        if kind == 'bytes':
            require(f['kind'] == 2 and bytes.fromhex(arg) == b'internal error: entered unreachable code'
                    and im.at(addr, 40).hex() == arg, 'panic string')
            row['literal'] = arg
        elif kind == 'data':
            _, size, line, col = struct.unpack('<QQII', im.at(addr, 24))
            require(f['kind'] == 2 and C.rust_location(obj, name, off) == (line, col)
                    and im.at(relative[addr], size).endswith(b'/serde_json/src/ser.rs'), 'Location')
            row.update(path_va=relative[addr], line=line, column=col)
        elif kind == 'symbol':
            row['symbol'] = R.short(arg)
            dest = addr
            if f['kind'] == 9:
                slot, = [slot for suffix, slot in C.SLOTS.items() if arg.endswith(suffix)]
                require(slot == addr, 'GOT')
                if arg == 'memcpy':
                    out.append(row)
                    continue
                dest = relative[slot]
                row['pointee'] = dest
            else:
                require(f['kind'] == 4 and code[off-1] == 0xe8, 'PLT32 call')
                matches = [a for label, a in DIRECT.items() if label in arg]
                if matches:
                    require(matches == [addr], 'direct call')
                else:
                    require(addr == nested and 'collect_seq' in arg, 'payload edge')
                    row['callee_checks'] = collector(im, relative, funcs, arg)
                    nested = None
            target = im.body(dest)
            source = funcs[arg]
            row.update(target_bytes=len(target), target_sha256=digest(target),
                       object_bytes=len(source[1]), object_sha256=digest(source[1]),
                       qualified=C.qualified(source, target))
            require(row['qualified'] or dest == 0x5012860,
                    'unexpected unmatched helper')
        else:
            raise ValueError(kind)
        out.append(row)
    require(nested is None, 'missing nested serializer')
    return out


def measure(im, fdes, relative, folder):
    exe, linked, funcs = C.load(folder)
    ef = C.frames(exe)
    selected, callers = {}, {}
    for parent, variant, sites in [(0x53bf840, 'VoteGlobalAction', {**VOTES, **OTHER}),
                                   (0x519d650, 'Hip3DeployAction', HIP)]:
        candidates = []
        for name, mapping in C.edges(im, funcs, parent, variant, sites):
            fits = {s: C.qualified(funcs[n], im.body(sites[s][0])) for s, n in mapping.items()}
            sizes = {hex(s): len(funcs[n][1]) for s, n in mapping.items()}
            candidates.append((sum(fits.values()), name, mapping, fits, sizes))
        candidates.sort()
        count = 3 if parent == 0x53bf840 else 1
        require([row[0] for row in candidates] == [0, count], 'sibling control')
        _, caller, mapping, hits, sizes = candidates[1]
        require(all(ok == (s not in OTHER) for s, ok in hits.items()), 'unexpected edges')
        print(hex(parent), variant, 'sibling and selected lengths', candidates[0][4], sizes)
        callers[hex(parent)] = dict(symbol=R.short(caller), sha256=digest(im.body(parent)),
                                    sibling=candidates[0][4], selected=sizes)
        selected.update(mapping)
    require(funcs[selected[0x519e1b7]][1] == funcs[selected[0x53c1641]][1], 'shared target')
    records, bodies = [], bytearray()
    for site, (start, size, key, nested) in {**VOTES, **HIP}.items():
        name = selected[site]
        obj, code, fields = funcs[name]
        address, n = linked[name]
        require(n == size, 'linked extent')
        frame = C.link.frame(exe, ef[address], size)
        require(frame == C.link.frame(im.data, fdes[start], size), 'CIE and CFI')
        ops = bindings(im, relative, funcs, name, start, nested)
        masks = [f for f, _ in fields]
        target = im.body(start)
        raw = compare(code, target, masks)
        require(raw['relocation_qualified'] and raw['non_relocation_bytes'] == size-4*len(masks), 'mask')
        fixed = set(range(size)) - {f['offset']+j for f in masks for j in range(4)}

        def valid(data):
            return (len(data) == size and all(data[i] == code[i] for i in fixed)
                    and all(start+op['offset']+4+struct.unpack_from('<i', data, op['offset'])[0]
                            == op['destination'] for op in ops))

        for omit in range(len(masks)):
            require(not compare(code, target, masks[:omit] + masks[omit+1:])['relocation_qualified'],
                    'unnecessary field')
        require(valid(target) and not valid(target[:-1]) and not valid(target+b'\0'), 'bounds')
        for i in range(size):
            bad = bytearray(target)
            bad[i] ^= 1
            require(not valid(bad), 'mutation')
        print(hex(site), key, hex(start), hex(start+size), raw['raw_equal_bytes'],
              raw['non_relocation_bytes'], len(masks), 'nested', hex(nested) if nested else '-')
        if nested:
            child, = [o for o in ops if o['destination'] == nested]
            calls = child['callee_checks']
            child['separate_build'] = C.collection_witness(im, nested)
            print('collector', child['object_bytes'], 'vs', child['target_bytes'],
                  'calls', len(calls), 'unmatched',
                  [hex(o['destination']) for o in calls if o.get('qualified') is False])
        if site not in SITES and site not in HIP:
            require(start == 0x5118ac0 and digest(code) ==
                    '3c19c78ec7136bb424d00bfb80fc318fdff96c8d2cc91f01173b4bbe735c6661',
                    'Q reference body')
            print('Q already registered, comparison only')
            continue
        if site in HIP:
            require(ops == records[-1]['operands'] and masks == records[-1]['relocations'],
                    'distinct source edges must agree on destinations and helpers')
            records[-1]['shared_site'] = site
            continue
        records.append(dict(start=start, end=start+size, caller_site=site, key=key,
                            symbol=R.short(name), source_offset=len(bodies), source_body_sha256=digest(code),
                            target_sha256=digest(target), frame=frame, comparison=raw,
                            relocations=masks, operands=ops))
        bodies.extend(code)
    require(len({r['source_body_sha256'] for r in records}) == len(SITES), 'body count')
    return dict(target_sha256=R.SHA, callers=callers, records=records), bytes(bodies)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(args.builds[0].resolve() != args.builds[1].resolve(), 'distinct builds')
    im = R.Image(R.NODE.read_bytes())
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    fdes, relative = C.frames(im.data), C.dynamics(im)
    doc, data = measure(im, fdes, relative, args.builds[0])
    require((doc, data) == measure(im, fdes, relative, args.builds[1]), 'independent builds')
    rows = doc['records']
    print('bytes', len(data), 'raw', sum(r['comparison']['raw_equal_bytes'] for r in rows),
          'fixed', sum(r['comparison']['non_relocation_bytes'] for r in rows))
    print('Equal CIE/CFI, no LSDA. Rejected all single-byte XOR-1 mutations, omitted fields and +/-1 lengths.')
    for file, blob in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', data)]:
        if args.write:
            (HERE/file).write_bytes(blob)
        require((HERE/file).read_bytes() == blob, file)
        print(file, digest(blob))
    if args.register:
        register()



def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    windows = []
    for i, (row, site) in enumerate(zip(records, SITES, strict=True)):
        start, size, key, _ = SITES[site]
        require(row['start'] == start and row['end'] == start+size and row['key'] == key, 'scope')
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='foundation', dependency='vendored-crates',
            target='node115', start=start, end=start+size, target_body_sha256=row['target_sha256'],
            label=f'serde TaggedSerializer::serialize_newtype_variant (JSON key {key})',
            boundary_basis='Whole .text FDE with matching linked symbol extent, CIE/CFI, no LSDA',
            source_kind='Rust serde/serde_json generic from RE-010 serializer harness',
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
