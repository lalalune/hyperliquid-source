"""RE-005 #3912. Resolve JSON payloads and specialized Serde callees in the Project build."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-json-payloads-50cb540'
spec = importlib.util.spec_from_file_location(
    'pretty_votes', ROOT/'research/work-items/RE-005-i3912-pretty-vote-variants/census.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

R = C.R
WINDOW_PREFIX = 'node115-aw-json-payloads-'
PAYLOADS = {
    0x50cb540: (1069, 'TemplateInstance', [0x5131466, 0x504ee9f],
                ['id', 'keywordToValue', 'internal error: entered unreachable code']),
    0x50d54a0: (696, 'AuthorizeAqav2RoleAction', [0x4d897f6],
                ['AuthorizeAqav2RoleAction', 'token', 'role', 'treasury', 'technical']),
}
# Parent, type and variant call -> writer, writer length, tag, collector, collector length.
# A zero final length selects the writer itself.
GROUPS = [
    (0x36a8550, 'Hip3DeployAction', {
        0x36a89d8: (0x47260d0, 1071, 'setMarginModes', 0x45f5370, 0),
        0x36a8d98: (0x4724dc0, 1071, 'setOpenInterestCaps', 0x45efa60, 0),
        0x36a901e: (0x472b4e0, 1071, 'setDeployerFees', 0x462a1c0, 0),
        0x36a9055: (0x4722d00, 1071, 'setMarginTableIds', 0x45fd0f0, 0)}),
    (0x519d650, 'Hip3DeployAction', {
        0x519de98: (0x511c6c0, 1071, 'setOpenInterestCaps', 0x502f2d0, 0),
        0x519e11e: (0x5119890, 1071, 'setDeployerFees', 0x5005ef0, 0)}),
    (0x53bf840, 'VoteGlobalAction', {
        0x53c0068: (0x5119cc0, 1071, 'xx', 0x4fffa00, 0),
        0x53c126a: (0x511a830, 969, 'o', 0x50fc010, 0),
        0x53c146e: (0x511c100, 963, 'W', 0x4dfe400, 0),
        0x53c1fcf: (0x511da00, 1071, 'ggg', 0x5007750, 0)}),
    (0x519c740, 'Hip3DeployAction', {
        0x519cbc8: (0x512d210, 752, 'setMarginModes', 0x5056be0, 1569),
        0x519d245: (0x5121300, 752, 'setMarginTableIds', 0x50533a0, 1647)}),
    (0x53affb0, 'VoteGlobalAction', {
        0x53b0578: (0x511bab0, 766, 'iii', 0x50048a0, 1874),
        0x53b133c: (0x512c0d0, 752, 'n', 0x5063970, 1724),
        0x53b147f: (0x511aec0, 752, 'c', 0x50242a0, 1498),
        0x53b1ac1: (0x51262d0, 752, 'j', 0x503c160, 1779),
        0x53b273f: (0x5129270, 766, 'ggg', 0x5040bd0, 1874)}),
]
SIZES = {a: v[0] for a, v in PAYLOADS.items()}
for _, _, group in GROUPS:
    for a, length, _, child, size in group.values():
        SIZES[child if size else a] = size or length


def edge(im, site, dest):
    require(im.at(site, 1) == b'\xe8' and im.operand(site, 1) == dest, 'call edge')


def payloads(im, funcs):
    for a, (size, kind, sites, literals) in PAYLOADS.items():
        candidates = [n for n in funcs if '..'+kind+'$GT$9serialize' in n]
        name, = [n for n in candidates if C.qualified(funcs[n], im.body(a))]
        siblings = sorted(len(funcs[n][1]) for n in candidates if n != name)
        require(siblings and size not in siblings, 'payload siblings')
        print(kind, 'excluded sibling sizes', siblings)
        for site in sites:
            edge(im, site, a)
        if a == 0x50cb540:
            parent = 0x5131410
            caller, = [n for n, fn in funcs.items() if 'serialize_field' in n
                       and C.qualified(fn, im.body(parent))
                       and any(f['offset'] == sites[0]+1-parent and w == ('symbol', name)
                               for f, w in fn[2])]
            labels = [w for f, w in funcs[caller][2] if w[0] == 'bytes'
                      and R.refers(im, parent, f['offset'], w)]
            require(labels[0] == ('bytes', b'namedOutcomeTemplateInstance'.hex()), 'variant field')
        else:
            for pc, label in [(0x4d8979b, b'Action'), (0x4d897af, b'AuthorizeAqav2Role'),
                              (0x4d897c4, b'type'), (0x4d897d9, b'authorizeAqav2Role')]:
                require(im.at(pc, 3) == b'\x48\x8d\x05'
                        and im.at(im.operand(pc, 3), len(label)) == label, 'Action arm')
        yield a, name, kind, dict(calls=sites, excluded_sizes=siblings)


def child_call(im, writer, fn, dest):
    (field, (_, name)), = [(f, w) for f, w in fn[2] if w[0] == 'symbol' and 'collect_seq' in w[1]]
    site = writer+field['offset']-1
    require(field['kind'] == 4 and fn[1][field['offset']-1] == 0xe8, 'collector field')
    edge(im, site, dest)
    return site, name


def variants(im, funcs):
    for parent, kind, group in GROUPS:
        sites = {site: details[:4] for site, details in group.items()}
        choices = []
        for name, mapping in C.edges(im, funcs, parent, kind, sites):
            score = sum(C.qualified(funcs[n], im.body(group[s][0])) for s, n in mapping.items())
            choices.append((score, name, mapping))
        scores = sorted(v[0] for v in choices)
        print(hex(parent), kind, 'writer matches per parent', scores)
        require(scores == [0, len(group)], 'sibling')
        _, caller, selected = max(choices)
        for site, (writer, length, key, dest, size) in group.items():
            name = selected[site]
            detail = dict(parent=parent, caller=R.short(caller), site=site, writer=writer,
                          writer_object_sha256=digest(funcs[name][1]), nested=dest)
            if size:
                call, child = child_call(im, writer, funcs[name], dest)
                detail.update(calls=[call])
                yield dest, child, key, detail
            else:
                yield writer, name, key, detail
    # Same writer and same call offset as setMarginTableIds, different child.
    h = {0x53b154e: (0x5121300, 752, 'h', 0x50533a0)}
    sibling, = [funcs[m[0x53b154e]] for _, m in C.edges(im, funcs, 0x53affb0, 'VoteGlobalAction', h)
                if C.qualified(funcs[m[0x53b154e]], im.body(0x5121300))]
    _, child = child_call(im, 0x5121300, sibling, 0x50533a0)
    require(len(funcs[child][1]) == 1490 and len(im.body(0x50533a0)) == 1647, 'h control')
    print('h at 0x53b154e rejected as witness for 0x50533a0, collector 1490 vs 1647')


def operands(im, relative, funcs, name, start):
    obj, code, fields = funcs[name]
    target = im.body(start)
    decoder = C.Cs(C.CS_ARCH_X86, C.CS_MODE_64)
    decoder.detail = True
    insns = list(decoder.disasm(target, start))
    require(sum(i.size for i in insns) == len(target), 'decode')
    by_end = {i.address+i.size-start: i for i in insns}
    ops = []
    for f, (kind, arg) in fields:
        off = f['offset']
        require(f['width'] == 4 and f['addend'] == -4 and code[off:off+4] == bytes(4), 'field')
        ins = by_end[off+4]
        dest = im.operand(start, off)
        op = dict(offset=off, destination=dest, instruction=ins.address)
        if f['kind'] == 4:
            require(kind == 'symbol' and ins.mnemonic == 'call' and ins.bytes[0] == 0xe8, 'direct')
        else:
            require(ins.disp_size == 4 and ins.address+ins.disp_offset == start+off
                    and 'rip' in ins.op_str, 'rip relative')
        if kind == 'symbol':
            op['symbol'] = R.short(arg)
            if f['kind'] == 9:
                if arg == 'memcpy':
                    require(dest == C.SLOTS['memcpy'], 'import')
                    ops.append(op)
                    continue
                require(ins.mnemonic == 'call', 'indirect call')
                dest = relative[dest]
                op['pointee'] = dest
            else:
                require(f['kind'] == 4, 'call relocation')
            child = funcs[arg]
            require(C.qualified(child, im.body(dest)), f'helper mismatch at {dest:#x}')
            op.update(target_bytes=len(im.body(dest)), target_sha256=digest(im.body(dest)),
                      object_sha256=digest(child[1]))
        elif kind == 'data':
            _, size, line, col = struct.unpack('<QQII', im.at(dest, 24))
            path = im.at(relative[dest], size)
            require(f['kind'] == 2 and C.rust_location(obj, name, off) == (line, col)
                    and path.endswith(b'/serde_json/src/ser.rs'), 'location')
            op.update(path_va=relative[dest], line=line, column=col)
        else:
            require(kind == 'bytes' and f['kind'] == 2 and R.refers(im, start, off, (kind, arg)),
                    'data bytes')
            op['literal'] = bytes.fromhex(arg).decode('ascii')
        ops.append(op)
    if start in PAYLOADS:
        require([o['literal'] for o in ops if 'literal' in o] == PAYLOADS[start][3], 'payload keys')
    return ops


def measure(im, fdes, relative, folder):
    exe, linked, funcs = C.load(folder)
    ef = C.frames(exe)
    records, bodies = [], bytearray()
    text, = [s for s in im.sections if s['name'] == '.text']
    for start, name, key, witness in [*payloads(im, funcs), *variants(im, funcs)]:
        size = SIZES[start]
        _, code, fields = funcs[name]
        target = im.body(start)
        address, length = linked[name]
        require(text['address'] <= start < im.ends[start] <= text['address']+text['size']
                and im.ends[start] == start+size and len(code) == length == size, 'extent')
        frame = C.link.frame(exe, ef[address], size)
        require(frame == C.link.frame(im.data, fdes[start], size), 'CIE and CFI')
        ops = operands(im, relative, funcs, name, start)
        if 'writer' in witness and witness['writer'] == start:
            require(sum(o['destination'] == witness['nested'] for o in ops) == 1, 'nested')
        count = len(ops)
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
        print(hex(start), hex(start+size), key, 'raw', raw['raw_equal_bytes'],
              'fixed', raw['non_relocation_bytes'], 'fields', count)
        records.append(dict(start=start, end=start+size, key=key, witness=witness,
                            symbol=R.short(name), source_offset=len(bodies),
                            source_body_sha256=digest(code), target_sha256=digest(target),
                            frame=frame, comparison=raw, relocations=masks, operands=ops))
        bodies.extend(code)
    require([r['start'] for r in records] == list(SIZES), 'one per VA')
    require(len({r['target_sha256'] for r in records}) == len(SIZES), 'distinct target bodies')
    by_start = {r['start']: r for r in records}
    for a, b in [(0x47260d0, 0x4722d00), (0x4724dc0, 0x511c6c0),
                 (0x472b4e0, 0x5119890), (0x50048a0, 0x5040bd0)]:
        x, y = by_start[a], by_start[b]
        require(x['source_body_sha256'] == y['source_body_sha256']
                and x['relocations'] == y['relocations'], 'twin source')
        # The optional string collectors have the same callees. The writers do not.
        if a != 0x50048a0:
            require(x['witness']['nested'] != y['witness']['nested'], 'nested twins')
    print('Distinct object bodies', len({r['source_body_sha256'] for r in records}))
    return dict(target_sha256=R.SHA, records=records), bytes(bodies)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(len({p.resolve() for p in args.builds}) == 2, 'distinct builds')
    im = R.Image(R.NODE.read_bytes())
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    fdes = C.frames(im.data)
    relative = C.dynamics(im)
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
    for i, (row, start) in enumerate(zip(records, SIZES, strict=True)):
        require(row['start'] == start and row['end'] == start+SIZES[start], 'scope')
        key = row['key']
        if start in PAYLOADS:
            label = f'{key} JSON serializer'
        elif row['witness']['writer'] == start:
            label = f'serde TaggedSerializer::serialize_newtype_variant (pretty JSON {key})'
        else:
            label = f'serde Serializer::collect_seq (compact JSON {key})'
        window = dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='action-wire', target='node115',
            start=start, end=row['end'], target_body_sha256=row['target_sha256'], label=label,
            boundary_basis='Whole .text FDE with matching linked symbol extent, CIE/CFI, no LSDA',
            source_kind='Rust RE-010 serializer harness with Project iterator, rustc 1.95.0 ThinLTO',
            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            evidence=proof, relocations=dict(path=proof, pointer=['records', i, 'relocations']))
        if start not in PAYLOADS:
            window.update(component='foundation', dependency='vendored-crates')
        windows.append(window)
    return dict(windows=windows, evidence_sha256={source: bodies_sha, proof: census_sha})


def register():
    # As in RE-005-map-collectors-50548f0, register in scratch before writing the owning shards.
    require(HERE == ROOT/REL, 'packet path')
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for start, size in SIZES.items():
                require(w['end'] <= start or w['start'] >= start+size, w['id'])
    index = ROOT/'research/byte-windows.json'
    paths = {'action-wire': R.SHARD, 'foundation': ROOT/'research/byte-windows/dep-vendored-crates-06.json'}
    shards = {key: json.loads(path.read_bytes()) for key, path in paths.items()}
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        scratch = Path(tmp)
        folder = scratch/REL
        folder.mkdir(parents=True)
        for name in ('census.py', 'census.json', 'bodies.bin'):
            (folder/name).symlink_to(HERE/name)
        path = scratch/'research/byte-windows.json'
        path.write_text(json.dumps(dict(windows=[], evidence_sha256={}), sort_keys=True))
        previous = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = previous
        result = json.loads(path.read_bytes())
    for component, shard in shards.items():
        shard['windows'] = [w for w in shard['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
        shard['windows'].extend(w for w in result['windows'] if w['component'] == component)
        paths[component].write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads(index.read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
