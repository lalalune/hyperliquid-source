"""Predict links in four #115 SpotDeployAction FDEs with the measured code removed."""
import argparse
import capstone
from functools import lru_cache
from collections import Counter, defaultdict
import copy
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-005-i3912-spot-deploy-json'))
import check as J

R, require = J.R, J.require

# Existing writer assignments. The other two arm offsets in each dispatcher are
# Hip3DeployAction and UserOutcomeAction, independent of the spot arm.
PARENTS = {
    0x53855a0: (0x4d89700, 9495, 562),
    0x5386ff0: (0x4d84400, 10371, 600),
    0x5388950: (0x4d86d80, 10371, 600),
    0x538a2b0: (0x4d81e00, 9495, 562),
}
REL = HERE.relative_to(R.ROOT).as_posix()


def objects(directory):
    functions, data = {}, {}
    for path in sorted((directory / R.TRIPLE / 'release/deps').glob('alt_action_harness-*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            found, shared = R.read_object(path)
            data.update(shared)
            for name, body, fields in found:
                functions[name] = body, fields
    return {name: (body, [(f, data.get(v, (k, v)) if k == 'symbol' and f['kind'] == 2 else (k, v))
                          for f, (k, v) in fields]) for name, (body, fields) in functions.items()}


def writers(functions, compact):
    for name, (body, fields) in functions.items():
        if '..SpotDeployAction$GT$9serialize17h' not in name:
            continue
        if len(body) == 6729:
            start = 0x53855a0 if compact else 0x538a2b0
            packet = J.HERE
        elif len(body) == 6483 and not compact:
            struct_helper, = {v for _, (k, v) in fields if k == 'symbol' and 'serialize_struct_variant' in v}
            first, second = [v for _, (k, v) in functions[struct_helper][1]
                             if k == 'symbol' and 'write_str17h' in v]
            start = 0x5386ff0 if first != second else 0x5388950
            packet = J.PACKET
        else:
            continue
        require(body == (packet / 'bodies.bin').read_bytes(), 'unlinked writer')
        yield start, body, fields


def hidden(image, fill):
    other = copy.copy(image)
    other.ends = image.ends.copy()
    data = bytearray(image.data)
    text, = [s for s in image.sections if s['name'] == '.text']
    for start in PARENTS:
        size = other.ends.pop(start) - start
        offset = start - text['address'] + text['offset']
        data[offset:offset + size] = bytes([fill]) * size
    other.data = bytes(data)
    return other


def matches(image, start, body, fields):
    return (image.ends.get(start) == start + len(body)
            and R.compare(body, image.body(start), [f for f, _ in fields])['relocation_qualified']
            and all(R.refers(image, start, f['offset'], w) is not False for f, w in fields))


def literals(image, start, body, fields, tables):
    # Discover disjoint middle-band layout witnesses by code, literals and table.
    peers = [a for a, e in image.ends.items() if e - a == len(body) and matches(image, a, body, fields)]
    require(peers and max(peers) < min(PARENTS), 'literal witnesses')
    base, ro, index = tables
    (field, (_, slots)), = [(f, w) for f, w in fields if w[0] == 'table']
    table, = [p for p in index[start + slots[0]]
              if all(p + n - start == slot for (n,), slot in
                     zip(struct.iter_unpack('<i', image.at(p, 4 * len(slots))), slots, strict=True))]
    require(len(slots) == 16 and all(0 <= i < len(body) for i in slots), 'table bounds')
    placements = [dict(rule='table', offsets=[field['offset']], va=table, slots=slots)]
    groups = defaultdict(list)
    for f, (k, value) in fields:
        if k == 'bytes':
            groups[bytes.fromhex(value)].append(f['offset'])
    for key, offsets in groups.items():
        origin, = {image.operand(a, o) for a in peers for o in offsets}
        # The shared short, aligned constants precede the first writer pool.
        # For local strings use the nearest matching context after the jump table.
        if origin < 0x500000:
            dest, context = origin, key
        else:
            contexts = [image.at(origin - left, len(key) + 5) for left in (0, 5)]
            options = [(base + i + left, c) for left, c in zip((0, 5), contexts)
                       if (i := ro.find(c, table - base)) >= 0]
            dest, context = min(options)
            require(table < dest < table + 0x10000, 'local string pool')
        require(image.at(dest, len(key)) == key, 'literal bytes')
        placements.append(dict(rule='literal', offsets=offsets, va=dest, key=key.decode(),
                               origin=origin, context=context.hex()))
    return peers, placements


def calls(image, start, fields, functions):
    # Search the nearby payload FDEs by complete object text and data. Use full
    # object names, including compiler and LLVM suffixes, as edges within one build.
    parent, hip, outcome = PARENTS[start]
    siblings = set()
    for off in (hip, outcome):
        require(image.at(parent + off - 1, 1) == b'\xe8', 'sibling call opcode')
        siblings.add(image.operand(parent, off))
    variant, = {v for _, (k, v) in fields if k == 'symbol' and 'serialize_struct_variant' in v}
    groups = defaultdict(list)
    for f, (k, v) in fields:
        if k == 'symbol':
            groups[f['kind'], v].append(f['offset'])
    nearby = defaultdict(list)
    for a, e in image.ends.items():
        if 0x5170000 <= a < 0x53e0000 or a in siblings:
            nearby[e-a].append(a)
    hits = defaultdict(list)
    for name, (code, rel) in functions.items():
        if not R.own(name) or 'SpotDeployAction' in name or '$GT$9serialize17h' not in name:
            continue
        if not any(k == 'bytes' for _, (k, v) in rel):
            continue
        if any(f['kind'] not in (2, 4, 9) or f['addend'] != -4 for f, _ in rel):
            continue
        tags = {v for _, (k, v) in rel if k == 'symbol' and 'serialize_struct_variant' in v}
        for a in nearby[len(code)]:
            if not matches(image, a, code, rel):
                continue
            if a in siblings and tags != {variant}:
                continue
            for f, (k, v) in rel:
                pair = f['kind'], v
                if a not in siblings and tags and 'drop_in_place' not in str(v) and not (
                        'CValidatorAction' in name and tags == {variant} and 'serialize_field' in str(v)):
                    continue
                if k == 'symbol' and pair in groups:
                    o = f['offset']
                    hits[pair].append((a, o, image.operand(a, o), R.short(name), R.digest(code)))
    placed, unresolved = [], []
    for pair, offsets in groups.items():
        witnesses = sorted(set(hits[pair]))
        same = [h for h in witnesses if h[0] in siblings]
        block = [h for h in witnesses if h[0] >> 20 == start >> 20]
        chosen = block if block and len({h[2] for h in same}) != 1 else same or witnesses
        destinations = sorted({h[2] for h in chosen})
        if len(destinations) != 1:
            unresolved.append(dict(offsets=offsets, candidates=destinations, symbol=R.short(pair[1])))
            continue
        va, = destinations
        require(pair[0] == 9 or va in image.ends or pair[1] == '_Unwind_Resume', 'callee boundary')
        rule = 'sibling' if chosen is same else 'block' if chosen is block else 'nearby'
        placed.append(dict(rule=rule, offsets=offsets, va=va, witness=chosen[0],
                           sites=len(chosen), symbol=R.short(pair[1])))
    return placed, unresolved


def close_calls(image, start, peers, functions, fields, unresolved):
    """Use disjoint child code for destination selection only, never as source text."""
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    dis.detail = True
    high = [a for a in image.ends if 0x5000000 <= a < 0x51b0000]

    @lru_cache(None)
    def shape(a):
        raw = bytearray(image.body(a))
        edges = []
        size = 0
        for ins in dis.disasm(bytes(raw), a):
            size += ins.size
            if ins.mnemonic in ('call', 'jmp') and ins.imm_size == 4:
                off = ins.address - a + ins.imm_offset
                if a <= image.operand(a, off) < image.ends[a]:
                    continue
            elif ins.disp_size == 4 and 'rip' in ins.op_str:
                off = ins.address - a + ins.disp_offset
            else:
                continue
            require(off + 4 == size, 'trailing displacement')
            edges.append((off, image.operand(a, off)))
            raw[off:off+4] = bytes(4)
        require(size == len(raw), 'incomplete helper decode')
        return bytes(raw), edges

    def direct(a):
        return [d for _, d in shape(a)[1] if d in image.ends]

    def keys(a):
        names = (b'name', b'szDecimals', b'weiDecimals')
        if not 0x5000000 <= a < 0x6000000 or len(image.body(a)) > 2048:
            return False
        if all(any(image.at(d, len(k)) == k for _, d in shape(a)[1]) for k in names):
            return True
        # Immediate stores, including overlapping stores of weiDecim and mals.
        values = [i.bytes[i.imm_offset:] for i in dis.disasm(image.body(a), a)
                  if i.mnemonic in ('mov', 'movabs') and i.imm_size]
        return all(k in values for k in (b'name', b'szDecima', b'ls', b'weiDecim', b'mals'))

    def newtype(offset):
        symbol, = [v for f, (k, v) in fields if f['offset'] == offset and k == 'symbol']
        child, rel = functions[symbol]
        if start in (0x53855a0, 0x538a2b0):
            candidates = [a for a in high if matches(image, a, child, rel)]
            paths = [[a, d] for a in candidates for d in direct(a) if keys(d)]
        else:
            # A two-entry map has a first tag entry, then a payload entry.
            # Look for its fixmap store and both TokenSpec routes of the latter.
            candidates, paths = [], []
            for a in high:
                b = image.body(a)
                if not 200 <= len(b) <= 1024 or b'\x82' not in b[:96]:
                    continue
                if not any(i.mnemonic == 'mov' and i.imm_size == 1 and i.bytes[-1] == 0x82
                           and i.operands[0].type == capstone.x86.X86_OP_MEM
                           for i in dis.disasm(b[:96], a)):
                    continue
                edges = direct(a)
                if len(edges) < 2:
                    continue
                candidates.append(a)
                entry = edges[1]
                if not 0x5200000 <= entry < 0x5400000:
                    continue
                dests = direct(entry)
                if len(dests) == 4 and all(keys(d) for d in dests[2:]):
                    if (dests[0] == dests[1]) == (dests[2] == dests[3]) == (start == 0x5388950):
                        paths.append([a, entry] + dests)
        path, = paths
        return dict(rule='newtype', va=path[0], path=path, candidates=candidates)

    result = []
    for group in unresolved:
        offsets = group['offsets']
        if 'serialize_newtype_variant' in group['symbol']:
            row = newtype(offsets[0])
        else:
            ref, = {image.operand(a, o) for a in peers for o in offsets}
            template, edges = shape(ref)
            candidates = [a for a in high if image.ends[a] - a == len(template) and shape(a)[0] == template]
            filtered = candidates
            if len(candidates) > 1:
                filtered = [a for a in candidates if len(direct(ref)) == len(direct(a)) and
                            all(x == y or shape(x)[0] == shape(y)[0]
                                for x, y in zip(direct(ref), direct(a)))]
            va, = filtered
            row = dict(rule='peer-child', va=va, peer=ref, candidates=candidates,
                       witness_edges=edges, target_edges=shape(va)[1], fixed_sha256=R.digest(template))
        result.append(dict(row, offsets=offsets, symbol=group['symbol']))
    return result


def predict(image, builds):
    ro, = [s for s in image.sections if s['name'] == '.rodata']
    base = ro['address']
    data = image.at(base, ro['size'])
    index = defaultdict(list)
    for i, (rel,) in enumerate(struct.iter_unpack('<i', data[:len(data)//4*4])):
        p = base + i*4
        if min(PARENTS) <= p + rel < 0x538bd00:
            index[p + rel].append(p)
    result = {}
    for compact, functions in builds:
        for start, body, fields in writers(functions, compact):
            require(start not in result, 'distinct writers')
            peers, data_links = literals(image, start, body, fields, (base, data, index))
            code_links, unresolved = calls(image, start, fields, functions)
            extra = close_calls(image, start, peers, functions, fields, unresolved)
            result[start] = (body, [f for f, _ in fields], peers, data_links + code_links + extra, [])
    require(set(result) == set(PARENTS), 'writer coverage')
    return result


def verify(image, predictions):
    archive = bytearray()
    records = []
    for start in PARENTS:
        body, fields, peers, groups, unresolved = predictions[start]
        target = image.body(start)
        original = R.compare(body, target, fields)
        require(original['relocation_qualified'], 'initial comparison')
        linked = bytearray(body)
        masks = {f['offset']: f for f in fields}
        counts = Counter()
        for group in groups:
            for off in group['offsets']:
                f = masks.pop(off)
                require(f['width'] == 4 and f['addend'] == -4 and not any(body[off:off+4]), 'object slot')
                rel = group['va'] + f['addend'] - (start + off)
                struct.pack_into('<i', linked, off, rel)
                require(linked[off:off+4] == target[off:off+4], f'bad prediction {start:#x}+{off}')
                require(struct.pack('<i', rel + 8) != target[off:off+4], 'shift control')
                counts[f['kind']] += 1
        require(sorted(masks) == sorted(i for g in unresolved for i in g['offsets']), 'omitted slots')
        remaining = list(masks.values())
        after = R.compare(linked, target, remaining)
        require(after['raw_equal'] and not remaining, 'residuals')
        require(not R.compare(bytes([linked[0] ^ 1]) + linked[1:], target, remaining)['relocation_qualified'],
                'opcode control')
        restored = bytearray(linked)
        for f in fields:
            struct.pack_into('<i', restored, f['offset'], 0)
        require(restored == body, 'round trip')
        print(hex(start), len(body), 'raw', original['raw_equal_bytes'], '->', after['raw_equal_bytes'],
              'placed', sorted(counts.items()), 'residual', len(masks))
        records.append(dict(start=start, end=image.ends[start], target_body_sha256=R.digest(target),
                            unlinked_sha256=R.digest(body), source_offset=len(archive),
                            source_body_sha256=R.digest(linked), literal_witnesses=peers,
                            groups=groups, unresolved=unresolved, relocations=remaining,
                            before=original, after=after))
        archive.extend(linked)
    return dict(target_sha256=R.SHA, records=records), bytes(archive)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('directory', type=Path)
    p.add_argument('--build', action='store_true')
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    image = R.Image(R.NODE.read_bytes())
    print('RE-005 #3912 node #115', R.SHA)
    builds = []
    for mode in ('compact', 'pretty'):
        path = args.directory / mode
        if args.build:
            J.build(path, mode == 'compact')
        builds.append((mode == 'compact', objects(path)))
    predictions = predict(hidden(image, 0), builds)
    require(predictions == predict(hidden(image, 255), builds), 'redaction control')
    doc, archive = verify(image, predictions)
    for name, data in [('comparison.json', (json.dumps(doc, sort_keys=True, separators=(',', ':'))+'\n').encode()),
                       ('placed.bin', archive)]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name)
        print(name, R.digest(data))
    print('00/ff redactions equal, +8 shifts rejected, opcode flips rejected, unlinked bytes recovered')


if __name__ == '__main__':
    main()
