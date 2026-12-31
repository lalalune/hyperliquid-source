"""RE-005 #3912. Compact JSON element projection in two Hip3 map collectors."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-map-collectors-50548f0'
spec = importlib.util.spec_from_file_location(
    'pretty_votes', ROOT/'research/work-items/RE-005-i3912-pretty-vote-variants/census.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

R = C.R
WINDOW_PREFIX = 'node115-aw-map-collectors-'
WRITERS = {0x519cf88: (0x5121bf0, 757, 'setOpenInterestCaps', 0x50548f0), **C.FEES}
SITES = {0x519cf88: (0x50548f0, 1874, 'setOpenInterestCaps', 27),
         0x519d20e: (0x5013810, 1585, 'setDeployerFees', 21)}
HELPERS = {0x5139c70: 'Iterator$GT$4next', 0x51382d0: 'Iterator$GT$4next',
           0x50a3510: 'format_escaped_str_contents', 0x5963a10: 'do_reserve_and_handle',
           0x519a2b0: 'Hip3DeployerFee$GT$9serialize', 0x50fc010: 'u64$GT$5write'}


def follow(im, funcs):
    choices = []
    for caller, mapping in C.edges(im, funcs, 0x519c740, 'Hip3DeployAction', WRITERS):
        chain = {}
        for site, (writer, size, _, start) in WRITERS.items():
            name = mapping[site]
            _, code, fields = funcs[name]
            (field, (_, child)), = [(f, w) for f, w in fields
                                    if w[0] == 'symbol' and 'collect_seq' in w[1]]
            if C.qualified(funcs[name], im.body(writer)):
                off = field['offset']
                require(field['kind'] == 4 and code[off-1] == 0xe8
                        and im.operand(writer, off) == start, 'writer call')
                chain[site] = child, writer+off-1, digest(code)
        choices.append((len(chain), caller, chain))
    require(sorted(c[0] for c in choices) == [0, 2], 'writer sibling control')
    return max(choices)[1:]


def check_shared(im, funcs):
    # Previously registered by the pair-store packet. No new window.
    expected = C.collection_witness(im, 0x5012860)['source_sha256']
    edges = []
    for parent, variant, site, key in [(0x53bf840, 'VoteGlobalAction', 0x53c1641, 'u'),
                                       (0x519d650, 'Hip3DeployAction', 0x519e1b7, 'setFundingMultipliers')]:
        sites = {site: (0x5121ef0, 1071, key, 0x5012860)}
        writer, = [funcs[m[site]] for _, m in C.edges(im, funcs, parent, variant, sites)
                   if C.qualified(funcs[m[site]], im.body(0x5121ef0))]
        (field, (_, child)), = [(f, w) for f, w in writer[2] if w[0] == 'symbol' and 'collect_seq' in w[1]]
        require(field['kind'] == 4 and im.operand(0x5121ef0, field['offset']) == 0x5012860
                and C.qualified(funcs[child], im.body(0x5012860))
                and digest(funcs[child][1]) == expected, 'shared collector')
        edges.append((key, child))
    require(edges[0][1] != edges[1][1], 'distinct monomorphizations')
    print('u and setFundingMultipliers also reproduce 0x5012860, already registered', expected)
    return expected


def measure(im, fdes, folder):
    exe, linked, funcs = C.load(folder)
    ef = C.frames(exe)
    caller, selected = follow(im, funcs)
    records, bodies = [], bytearray()
    for site, (start, size, key, count) in SITES.items():
        name, call, writer_hash = selected[site]
        _, code, fields = funcs[name]
        target = im.body(start)
        address, length = linked[name]
        require(im.ends[start] == start + size and len(code) == length == size, 'extent')
        frame = C.link.frame(exe, ef[address], size)
        require(frame == C.link.frame(im.data, fdes[start], size), 'CIE and CFI')
        insns = list(C.Cs(C.CS_ARCH_X86, C.CS_MODE_64).disasm(target, start))
        calls = [i for i in insns if i.mnemonic == 'call']
        require(len(calls) == len(fields) == count and
                insns[-1].address+insns[-1].size == im.ends[start], 'full disassembly')
        ops = []
        for ins, (f, (kind, symbol)) in zip(calls, fields, strict=True):
            off = f['offset']
            require(kind == 'symbol' and f['width'] == 4 and f['addend'] == -4
                    and off == ins.address + ins.size-4-start and code[off:off+4] == bytes(4), 'field')
            dest = im.operand(start, off)
            op = dict(offset=off, destination=dest, symbol=R.short(symbol))
            if f['kind'] == 9:
                require(symbol == 'memcpy' and dest == C.SLOTS['memcpy']
                        and ins.bytes[:2] == b'\xff\x15', 'GOT')
            else:
                require(f['kind'] == 4 and ins.bytes[0] == 0xe8 and HELPERS[dest] in symbol, 'direct')
                child = funcs[symbol]
                require(C.qualified(child, im.body(dest)), 'callee')
                op.update(target_bytes=len(im.body(dest)), target_sha256=digest(im.body(dest)),
                          object_sha256=digest(child[1]))
                if dest == 0x519a2b0:
                    literals = []
                    for g, what in child[2]:
                        if what[0] == 'bytes':
                            require(R.refers(im, dest, g['offset'], what), 'fee data')
                            literals.append(bytes.fromhex(what[1]).decode())
                    require(literals == ['scale', 'growthMode'], 'fee fields')
                    op['literals'] = literals
            ops.append(op)
        masks = [f for f, _ in fields]
        raw = compare(code, target, masks)
        require(raw['relocation_qualified'] and raw['non_relocation_bytes'] == size-4*count, 'mask')
        fixed = set(range(size)) - {f['offset']+j for f in masks for j in range(4)}

        def valid(data):
            return (len(data) == size and all(data[i] == code[i] for i in fixed)
                    and all(start+op['offset']+4+struct.unpack_from('<i', data, op['offset'])[0]
                            == op['destination'] for op in ops))

        require(valid(target) and not valid(target[:-1]) and not valid(target+b'\0'), 'bounds')
        for i in range(size):
            changed = bytearray(target)
            changed[i] ^= 1
            require(not valid(changed), 'corruption')
        for i in range(count):
            require(not compare(code, target, masks[:i]+masks[i+1:])['relocation_qualified'], 'omission')
        print(key, hex(site), hex(call), hex(start), hex(im.ends[start]),
              'raw', raw['raw_equal_bytes'], 'fixed', raw['non_relocation_bytes'], 'calls', len(ops))
        records.append(dict(start=start, end=im.ends[start], key=key, caller_site=call,
                            variant_site=site, writer_object_sha256=writer_hash, symbol=R.short(name),
                            source_offset=len(bodies), source_body_sha256=digest(code),
                            target_sha256=digest(target), frame=frame, comparison=raw,
                            relocations=masks, operands=ops))
        bodies.extend(code)
    return dict(target_sha256=R.SHA, caller=R.short(caller), records=records,
                shared_collector_sha256=check_shared(im, funcs)), bytes(bodies)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=3)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(len({p.resolve() for p in args.builds}) == 3, 'distinct builds')
    im = R.Image(R.NODE.read_bytes())
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    fdes = C.frames(im.data)
    C.dynamics(im)
    _, _, control = C.load(args.builds[2])
    _, selections = follow(im, control)
    lengths = [len(control[selections[site][0]][1]) for site in SITES]
    require(lengths == [1886, 1573], 'map closure control')
    print('Previous map closure gives', lengths)
    doc, data = measure(im, fdes, args.builds[0])
    require((doc, data) == measure(im, fdes, args.builds[1]), 'independent builds')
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
            label=f'serde Serializer::collect_seq (compact JSON {key})',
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
