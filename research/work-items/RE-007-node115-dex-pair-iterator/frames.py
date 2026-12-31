"""Compare two complete #115 pair-write paths in one offline build (#3920, #11364)."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "state_census", HERE.parent / "RE-008-alt-state-decoders/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uw  # noqa: E402

# FDE start -> (body length, relative field -> destination within the comparison).
# Each compact-layout setter has its own continuation and its own family of helpers.
PLAN = {
    0x2bf2a60: (525, {472: 0x234d370}),
    0x54cf1b0: (525, {472: 0x5b97860}),
    0x54cf3c0: (525, {472: 0x5b97860}),
    0x234d370: (975, {78: 0x262ec80, 497: 0x262ec80, 791: 0x231e050}),
    0x5b97860: (975, {78: 0x4e19e90, 497: 0x4e19e90, 791: 0x5963a10}),
    0x262ec80: (613, {}),
    0x4e19e90: (613, {}),
    0x231e050: (142, {96: 0x231dc90}),
    0x5963a10: (142, {96: 0x5963650}),
    0x231dc90: (233, {}),
    0x5963650: (233, {}),
}
AFTER = {0x2bf2a60: 0x2beecd0, 0x54cf1b0: 0x54cae80, 0x54cf3c0: 0x54ca6b0}
OFFSETS = {525: [20, 52, 79, 106, 197, 208, 472, 521],
           975: [78, 300, 309, 497, 791, 933, 963, 971],
           613: [586, 592, 601, 607], 142: [19, 96, 138], 233: [111, 125, 168, 179]}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def destination(body, va, off):
    return va + off + 4 + struct.unpack_from('<i', body, off)[0]


def header(image, wanted):
    """Bind lookup positions to actual parsed FDEs, not inferred upper bounds."""
    section = image.secs['.eh_frame_hdr']
    off, base = section['offset'], section['address']
    tag, delta, count = struct.unpack_from('<4siI', image.data, off)
    require(tag == b'\x01\x1b\x03\x3b' and count * 8 + 12 == section['size'], 'header')
    require(base + 4 + delta == image.secs['.eh_frame']['address'], 'frame base')
    last = -1
    rows = {}
    for i in range(count):
        a, f = struct.unpack_from('<ii', image.data, off + 12 + i * 8)
        start = a + base
        require(start > last, 'lookup order')
        last = start
        if start in wanted:
            require(image.fdes[start]['fde'] == f + base, 'lookup mismatch')
            rows[start] = [i, a, f, base]
    require(rows.keys() == set(wanted), 'missing lookup row')
    return rows


def frame(record):
    """Preserve CFI padding, exception bytes, decoded sites, and resolved names."""
    keys = (*uw.FIELDS, 'sites', 'filters')
    return json.loads(json.dumps({k: record[k] for k in keys}, default=bytes.hex, sort_keys=True))


def arms(image, table, start):
    index = image._offset('.rodata', table)
    values = [table + delta - start for delta in struct.unpack_from('<4i', image.data, index)]
    require(len(set(values)) == 4 and all(0 <= d < 525 for d in values), 'jump table')
    return values


def candidate_objects(directory, linked):
    candidates = {}
    for path in census.objects(directory, 'dex_pair'):
        obj = census.Obj(path)
        origin = uw.Object(path.read_bytes())
        for func in obj.funcs:
            name, body, _, section, at = func
            if name not in linked.symbols or len(body) not in OFFSETS:
                continue
            code, fields = origin.body(section, at, len(body))
            require(body == code, 'object slice')
            candidates.setdefault(len(body), []).append((obj, origin, func, fields))
    return candidates


def extract(build, node):
    linked = uw.Image((build / 'dex_pair_bin').read_bytes())
    source = candidate_objects(build / 'deps', linked)
    reader = census.Target()
    rows, data = [], bytearray()
    for start, (size, _) in PLAN.items():
        target = node.body(start, size)
        choices = [v for v in source[size] if uw.same_code(v[2][1], v[3], target)]
        require(len(choices) == 1, f'{start:#x} candidates {len(choices)}')
        obj, origin, fn, fields = choices[0]
        name, code, rels, section, at = fn
        address = linked.symbols[name]
        body = linked.body(address, size)
        require(uw.same_code(body, fields, target), 'linked fixed bytes')
        oframe, lframe, tframe = origin.frame(section, at), linked.frame(address), node.frame(start)
        for record in (oframe, lframe):
            require(not uw.differences(record, tframe) and frame(record) == frame(tframe),
                    f'{start:#x} frame {uw.cause(record, tframe)}')
        counts, bad, _ = census.operand_check(reader, obj, fn, start)
        require(not bad and sum(counts.values()) == len(rels), 'operands')
        require(tuple(fields) == tuple((r[0], 4) for r in rels), 'relocation widths')
        operands = []
        for off, kind, sym, addend in rels:
            require(addend == -4 and kind in (2, 4, 9), 'unexpected relocation')
            a = destination(target, start, off)
            b = destination(body, address, off)
            item = dict(offset=off, kind=kind, addend=addend, node=a, linked=b)
            if kind == 9:
                require(a in reader.rel and reader.rel[a] in node.fdes and b in linked.slots, 'GOT')
                item.update(node_function=reader.rel[a], linked_name=linked.slots[b])
            elif size == 525 and off == 20:
                item['arms'] = arms(linked, b, address)
                require(item['arms'] == arms(node, a, start), 'branch offsets')
            elif kind == 4:
                item['linked_name'] = linked.names.get(b, sym.name)
            operands.append(item)
        rows.append(dict(start=start, linked=address, symbol=name, offset=len(data),
                         target_sha256=sha(target), object_sha256=sha(code), linked_sha256=sha(body),
                         object_raw=sum(a == b for a, b in zip(code, target)),
                         linked_raw=sum(a == b for a, b in zip(body, target)),
                         object_frame=frame(oframe), linked_frame=frame(lframe),
                         operands=operands, operand_classes=counts))
        data += code + body
    lookup = header(linked, {r['linked'] for r in rows})
    for row in rows:
        row['linked_header'] = lookup[row['linked']]
    return rows, bytes(data)


def flip(data, index):
    return data[:index] + bytes([data[index] ^ 1]) + data[index + 1:]


def check_edges(start, targets, sources, address_map):
    expected = PLAN[start][1]
    for off, child in expected.items():
        require(targets[off] == child, f'wrong target at {start:#x}+{off}')
        require(sources[off] == address_map[child], f'wrong source at {start:#x}+{off}')
    if start in AFTER:
        require(targets[208] == AFTER[start], 'unknown continuation')


def check_frame(actual, wanted):
    require(actual == wanted, 'unwind mismatch')


def check_field(data, address, at, expected):
    require(destination(data, address, at) == expected, 'displacement')


def reject(check, *args):
    try:
        check(*args)
    except ValueError:
        return
    raise ValueError('corruption accepted')


def replay(node, document, bodies):
    require(document['node'] == sha(node.data) == uw.SHA256, 'wrong node')
    rows = document['records']
    require([r['start'] for r in rows] == list(PLAN), 'comparison scope')
    addresses = {r['start']: r['linked'] for r in rows}
    require(len(set(addresses.values())) == 6, 'probe instances')
    lookup = header(node, PLAN)
    offset = obj_raw = linked_raw = fixed = field_count = frame_checks = closed = 0
    for row in rows:
        start = row['start']
        size, edges = PLAN[start]
        wanted = frame(node.frame(start))
        require(wanted['range'] == size and row['offset'] == offset, 'extent')
        require(lookup[start] == row['target_header'], 'node lookup')
        _, delta, _, base = row['linked_header']
        require(base + delta == addresses[start], 'probe lookup')
        check_frame(row['object_frame'], wanted)
        check_frame(row['linked_frame'], wanted)
        for key in ('cie', 'cfa', 'lsda'):
            raw = bytes.fromhex(wanted[key] or '')
            for i in range(len(raw)):
                changed = dict(row['object_frame'], **{key: flip(raw, i).hex()})
                reject(check_frame, changed, wanted)
            frame_checks += len(raw)
        target = node.body(start, size)
        obj, linked = bodies[offset:offset + size], bodies[offset + size:offset + size * 2]
        require(len(obj) == len(linked) == size, 'body bounds')
        offset += size * 2
        for k, b in [('object', obj), ('linked', linked), ('target', target)]:
            require(row[k + '_sha256'] == sha(b), k + ' body')
        operands = row['operands']
        require([r['offset'] for r in operands] == OFFSETS[size], 'unexpected mask')
        fields = tuple((off, 4) for off in OFFSETS[size])
        masks = {n for off, _ in fields for n in range(off, off + 4)}
        require(len(masks) == 4 * len(fields), 'overlap')
        for name, b in [('object', obj), ('linked', linked)]:
            require(uw.same_code(b, fields, target), name + ' differs')
            require(sum(x == y for x, y in zip(b, target)) == row[name + '_raw'], 'raw count')
            for i in range(size):
                if i not in masks:
                    require(not uw.same_code(flip(b, i), fields, target), 'body mutation')
        node_refs, probe_refs = {}, {}
        for ref in operands:
            at = ref['offset']
            kind = 2 if (size == 525 and at == 20) or (size == 613 and at in (586, 601)) else (
                4 if at in edges or (size, at) in ((525, 208), (975, 971)) else 9)
            require(ref['kind'] == kind and ref['addend'] == -4, 'relocation kind')
            node_refs[at] = destination(target, start, at)
            probe_refs[at] = destination(linked, row['linked'], at)
            check_field(target, start, at, ref['node'])
            check_field(linked, row['linked'], at, ref['linked'])
            if ref['kind'] == 9:
                va = ref['node_function']
                require(va in node.fdes and node.slots[ref['node']] == node.names.get(va, hex(va)), 'GOT')
            if size == 525 and at == 20:
                require(arms(node, ref['node'], start) == ref['arms'], 'dispatch')
            for i in range(at, at + 4):
                reject(check_field, flip(linked, i), row['linked'], at, ref['linked'])
        check_edges(start, node_refs, probe_refs, addresses)
        obj_raw += row['object_raw']
        linked_raw += row['linked_raw']
        field_count += len(fields)
        fixed += size - len(masks)
        closed += len(edges)
        print(f'{start:#x} size={size} fixed={size - len(masks)} fields={len(fields)} '
              f'CFI={len(wanted["cfa"]) // 2} LSDA={len(wanted["lsda"] or "") // 2} '
              f'calls={[(off, hex(addr)) for off, addr in edges.items()]}')
    require(offset == len(bodies) == 11002, 'trailing data')
    require((fixed, field_count, closed) == (5253, 62, 11), 'coverage')
    print(f'11 FDEs, 5501 bytes, object raw={obj_raw} linked raw={linked_raw}, '
          f'fixed={fixed}, fields={field_count}, internal edges={closed}')
    print(f'rejected {2 * fixed} body, {field_count * 4} displacement and {frame_checks} unwind mutations')


def build(node, work):
    env = dict(os.environ, CARGO_HOME=str(work / 'home'), CARGO_TARGET_DIR=str(work / 'target'),
               CARGO_INCREMENTAL='0', RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0')
    for action in ('build', 'test'):
        subprocess.run(['cargo', '+1.95.0', action, '--offline', '--locked', '--release'],
                       cwd=HERE / 'harness', env=env, check=True)
    records, bodies = extract(work / 'target/release', node)
    lookup = header(node, PLAN)
    for row in records:
        row['target_header'] = lookup[row['start']]
    payload = dict(node=uw.SHA256, records=records)
    return {'frames.json': (json.dumps(payload, indent=2, sort_keys=True) + '\n').encode(), 'bodies.bin': bodies}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--rebuild', action='store_true')
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    if args.write and not args.rebuild:
        ap.error('--write needs --rebuild')
    node = uw.load_target()
    if args.rebuild:
        (ROOT / 'work').mkdir(exist_ok=True)
        baseline = None
        for run in (1, 2):
            with tempfile.TemporaryDirectory(dir=ROOT / 'work') as d:
                result = build(node, Path(d))
            print('clean build', run, {name: sha(value) for name, value in result.items()})
            if baseline is not None:
                require(result == baseline, 'clean rebuild differs')
            baseline = result
        replay(node, json.loads(result['frames.json']), result['bodies.bin'])
        for name, data in result.items():
            if args.write:
                (HERE / name).write_bytes(data)
            else:
                require((HERE / name).read_bytes() == data, 'saved build differs')
    else:
        replay(node, json.loads((HERE / 'frames.json').read_bytes()), (HERE / 'bodies.bin').read_bytes())


if __name__ == '__main__':
    main()
