"""RE-005 #3912. Follow the numeric visitors of five buffered DEX votes."""
import argparse
import json
from pathlib import Path
import runpy
from collections import Counter

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM

HERE = Path(__file__).resolve().parent
shared = runpy.run_path("research/work-items/RE-005-i3912-json-action-readers/check.py")
R, U, OBJ, image, frames, data_refs = (shared[k] for k in ("R", "U", "OBJ", "image", "frames", "data_refs"))
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
# Suffix, expected primitive, buffered rmp and JSON (caller site, start, numeric callee).
CASES = [
    ("TransferLimits", "u64", (0x468a2a6, 0x3adbc20, 0x396fb20), (0x4685a3b, 0x3b1cc30, 0x396ef80)),
    ("OpenInterestSzCapPerPerp", "u64", (0x468a87e, 0x3b23030, 0x396fb20), (0x4686088, 0x3b019d0, 0x396ef80)),
    ("OpenInterestCap", "u64", (0x4689b54, 0x3b26da0, 0x396fb20), (0x46852bf, 0x3ac23f0, 0x396ef80)),
    ("DailyPxRange", "a nonzero u64", (0x4689f53, 0x3aeef40, 0x396f350), (0x4685708, 0x3afb0b0, 0x396f780)),
    ("MaxNUsersWithPositions", "usize", (0x468b32d, 0x3ad8650, 0x396f0f0), (0x4686b97, 0x3b179b0, 0x396f9b0)),
]
PREFIX = b"struct variant VoteGlobalAction::SetPerpDex"
VT = {"u64": ([0x6472be8], 0x38db960), "usize": ([0x6472c08], 0x38db760),
      "a nonzero u64": ([0x646cef0, 0x6473be0], 0x38db9e0)}


def body(row):
    return bytes.fromhex(row["hex"])


def collect(root, control):
    funcs = R.read_objects(root)
    by_name = {n: (b, f) for n, b, f in funcs}
    for path in sorted(root.glob('*.rcgu.o')):
        data = path.read_bytes()
        if data[:4] == b'\x7fELF':
            for n, b, f in R.read_object(path)[0]:
                by_name.setdefault(n, (b, f))
    rows = {}

    def save(n):
        b, fields = by_name[n]
        rows.setdefault(n, dict(hex=b.hex(), ops=fields))
        return rows[n]

    picked = {}
    for name, b, fields in funcs:
        tags = {bytes.fromhex(v[0]) for _, (k, v) in fields if k == 'strings' and bytes.fromhex(v[0]).startswith(PREFIX)}
        if not tags:
            continue
        tag, = tags
        suffix = tag[len(PREFIX):].split()[0].decode()
        rmp = any('rmp_serde' in str(v) and '6custom' in str(v) for _, (_, v) in fields)
        _, kind, mp, js = next(r for r in CASES if r[0] == suffix)
        if control and kind == "u64":
            continue
        _, a, _ = mp if rmp else js
        assert hex(a) not in picked and '14struct_variant' in name
        picked[hex(a)] = name
        save(name)
        for q, (k, v) in fields:
            if k != 'symbol' or v not in by_name:
                continue
            if q['kind'] == 4 or '3fmt17h' in v:
                save(v)
            if '15deserialize_u64' not in v or 'vt' in save(v):
                continue
            helper = save(v)
            offsets = [p['offset'] for p, (key, _) in helper['ops'] if key == 'data']
            refs = data_refs(root, v, offsets)
            helper['vt'] = refs
            for raw, sym in refs.values():
                save(sym)
    for path in sorted(root.glob('*.rcgu.o')):
        data = path.read_bytes()
        if data[:4] != b'\x7fELF':
            continue
        sizes = {len(b) for n, b, f in R.read_object(path)[0] if n in picked.values()}
        if sizes:
            for name, raw, _, cie, cfi, lsda in U.object_frames(OBJ.Object(data), sizes):
                if name in picked.values():
                    assert raw == body(rows[name])
                    rows[name].update(cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex())
    return dict(picked=picked, rows=rows)


def instructions(b):
    ins = list(cs.disasm(b, 0))
    assert sum(i.size for i in ins) == len(b)
    return ins


def rip(ins):
    return [i.address + i.disp_offset for i in ins if "rip" in i.op_str]


def validate(row):
    b = body(row)
    ins = instructions(b)
    positions = set(rip(ins)) | {i.address+i.imm_offset for i in ins if i.mnemonic == "call" and i.imm_size == 4}
    for q, ref in row["ops"]:
        p = q["offset"]
        assert p in positions and q["width"] == 4 and q["kind"] in (2, 4, 9)
        assert q["addend"] == -4 or (ref[0] == "table" and q["addend"] == 56)
        assert b[p:p+4] == bytes(4)
        positions.remove(p)
    assert not positions
    return ins


def metric(a, row):
    b, t = body(row), image.body(a)
    if len(b) != len(t):
        return f"extent {len(b)}/{len(t)}"
    result = R.compare(b, t, [q for q, _ in row['ops']])
    return (f"raw {result['raw_equal_bytes']}/{len(t)} fixed {result['non_relocation_bytes']} "
            f"misses {result['non_relocation_difference_offsets']}")


def check_number(rows, reader, d, label, control):
    names = [v for _, (k, v) in reader['ops'] if k == 'symbol' and '15deserialize_u64' in v]
    name, = set(names)
    helper = rows[name]
    validate(helper)
    expected = 'u64' if control else label
    # The source relocations to the local vtables are followed at object extraction.
    tables, fmt = VT[label]
    uses = set(image.operand(d, p) for p in rip(instructions(image.body(d))))
    assert uses.intersection({a for group, _ in VT.values() for a in group}) == set(tables)
    assert all(image.pointers[t+24] == fmt for t in tables)
    assert set(helper['vt']) == {str(q['offset']) for q, (k, _) in helper['ops'] if k == 'data'}
    formatter, = {sym for raw, sym in helper['vt'].values()}
    assert 'Expected$GT$3fmt' in formatter
    row = rows[formatter]
    validate(row)
    (q, (key, literal)), = row['ops']
    assert key == 'bytes' and q['offset'] == 14 and bytes.fromhex(literal).decode() == expected
    assert image.at(image.operand(fmt, 14), len(label)) == label.encode()
    assert image.body(fmt)[18:23] == b'\xba' + len(label).to_bytes(4, 'little')
    assert R.refers(image, fmt, 14, (key, literal)) == (not control)
    if d == 0x396f0f0 and not control:
        # A tempting 595-byte "solution" for the TransferLimits numeric helper.
        wrong = metric(0x396fb20, helper)
        assert 'misses []' in wrong
        assert not R.refers(image, VT['u64'][1], 14, (key, literal))
        print(' rejected usize for 0x396fb20', wrong, 'wrong formatter')
    if control:
        assert 'misses [19]' in metric(fmt, row)
    else:
        assert 'misses []' in metric(fmt, row)
        if d != 0x396fb20:
            assert 'misses []' in metric(d, helper)
            for q, ref in helper['ops']:
                assert R.refers(image, d, q['offset'], ref) is not False
                if ref[0] == 'data':
                    assert image.operand(d, q['offset']) in tables
        else:
            assert (len(body(helper)), len(image.body(d))) == (610, 595)
    if control and d == 0x396f9b0:
        assert 'misses []' in metric(d, helper)
    print(' numeric', hex(d), metric(d, helper), 'vtable', *map(hex, tables),
          'formatter', hex(fmt), expected, metric(fmt, row))
    return len(names)


def split(seq, stack):
    idx = max(j for j, i in enumerate(seq) if i.mnemonic == 'movabs' and i.op_str == 'rax, 0x8000000000000001')
    idx -= int(stack)
    end = next(j for j in range(idx, len(seq)) if seq[j].mnemonic == 'call')
    block = seq[idx:end]
    assert seq[end].size == 6 and all(i.operands[0].imm == seq[end+1].address
                                     for i in block if i.mnemonic.startswith('j'))
    return seq[:idx], block, seq[end:]


def call_sites(raw):
    # Rust cleanup table. Keep the type/action tail byte-for-byte.
    def leb():
        nonlocal pos
        value = shift = 0
        while True:
            x = raw[pos]
            pos += 1
            value |= (x & 127) << shift
            if x < 128:
                return value
            shift += 7
    pos = 2
    assert raw[:2] == b'\xff\x9b'
    type_offset = leb()
    assert pos + type_offset + 4 == len(raw)
    assert raw[pos] == 1
    pos += 1
    size = leb()
    end = pos + size
    entries = []
    while pos < end:
        start, length, pad, action = leb(), leb(), leb(), leb()
        entries.append((start, start+length, pad, action))
    assert pos == end
    return entries, raw[end:]


def trace(a, row, rows, source, target, seen):
    # Localize the discrepancy without treating any instruction as a mask.
    pre, diff, post = split(source, False)
    front, guard, back = split(target, a == 0x3adbc20)
    pairs = list(zip(pre, front, strict=True)) + list(zip(post, back, strict=True))
    mapping = {i.address: j.address for i, j in pairs}
    mapping[diff[0].address] = guard[0].address
    print(' cleanup source', diff[0].address, body(row)[diff[0].address:post[0].address].hex(),
          'target', guard[0].address, image.body(a)[guard[0].address:back[0].address].hex())
    assert 'setne and cmp jne lea test je' in ' '.join(i.mnemonic for i in guard)
    assert guard[next(j for j, i in enumerate(guard) if i.mnemonic == 'jne')-1].op_str == 'al, 1'
    mapping[len(body(row))] = len(image.body(a))
    local = bytes.fromhex(row["lsda"])
    entries, tail = call_sites(local)
    native, rest = call_sites(frames.read(frames.get(a)["lsda"], len(local)))
    assert tail == rest
    assert [(mapping[x], mapping[y], mapping[z], action) for x,y,z,action in entries] == native
    print(' LSDA checked entries', len(entries))
    fields = {q['offset']: (q, ref) for q, ref in row['ops']}
    branches = []
    count = Counter()
    for i, j in pairs:
        assert i.mnemonic == j.mnemonic, (i.address, j.address)
        if i.mnemonic.startswith('j') and i.operands[0].type == CS_OP_IMM:
            assert mapping[i.operands[0].imm] == j.operands[0].imm
            if i.bytes != j.bytes:
                branches.append([i.address, i.bytes.hex(), j.address, j.bytes.hex()])
            continue
        if 'rip' not in i.op_str and not (i.mnemonic == 'call' and i.imm_size == 4):
            assert i.bytes == j.bytes
            continue
        p = i.address+i.size-4
        q, ref = fields.pop(p)
        assert i.bytes[:-4] == j.bytes[:-4] and i.size == j.size
        off = j.address+j.size-4
        d = image.operand(a, off)
        key, value = ref
        count[key] += 1
        assert R.refers(image, a, off, ref) is not False, (hex(a), off, key)
        if key == 'table':
            assert not R.refers(image, a, off, ('table', value[::-1]))
        if key == 'symbol':
            if q['kind'] == 9:
                seen.setdefault((value, d), ('slot', hex(image.pointers.get(d, 0))))
            elif value in rows and d in image.ends:
                seen.setdefault((value, d), ('helper', metric(d, rows[value])))
            else:
                seen.setdefault((value, d), ('external or unavailable', ''))
        elif key == 'data':
            seen.setdefault((key, d), ('unresolved', ''))
    assert not fields
    assert image.operand(a, back[0].address+2) == 0x64df4a0 and image.pointers[0x64df4a0] == 0x635de30
    print(' other instructions', len(pairs), dict(sorted(count.items())), 'changed local branches', branches)


def check(doc, control):
    rows = doc['rows']
    assert len(doc['picked']) == (4 if control else 10)
    seen = {}
    for suffix, label, mp, js in CASES:
        if control and label == 'u64':
            continue
        for caller, (site, a, d) in [(0x4689590, mp), (0x4684ce0, js)]:
            assert caller <= site < image.ends[caller]-4 and image.at(site, 1) == b'\xe8'
            assert image.operand(site, 1) == a
            row = rows[doc['picked'][hex(a)]]
            b, t = body(row), image.body(a)
            fr = frames.get(a)
            assert len(t) == fr['size'] and len(t) != len(b)
            source, target = validate(row), instructions(t)
            expected = PREFIX+suffix.encode()+b' with '+(b'3' if suffix == 'TransferLimits' else b'2')+b' elements'
            offsets = [p for p in rip(target) if R.refers(image, a, p, ('strings', [expected.hex()]))]
            assert len(offsets) == (3 if a == 0x3adbc20 else 2)
            assert sum(ref == ['strings', [expected.hex()]] for q, ref in row['ops']) == len(offsets)
            calls = [i.address+1 for i in target if i.mnemonic == 'call' and i.imm_size == 4
                     and image.operand(a, i.address+1) == d]
            assert len(calls) == (4 if suffix == 'TransferLimits' else 2)
            print(suffix, hex(caller), hex(site), hex(a), hex(a+len(t)), 'FDE', hex(fr['fde']),
                  'LSDA', hex(fr['lsda']), 'source/target', len(b), len(t), 'refs', offsets, 'numeric operands', calls)
            print(' hashes', R.digest(b), R.digest(t))
            assert check_number(rows, row, d, label, control) == len(calls)
            if not control and abs(len(b)-len(t)) < 10:
                cie, cfi, lsda = (bytes.fromhex(row[k]) for k in ('cie','cfi','lsda'))
                assert cie == fr['cie'] and cfi == fr['code']
                raw = frames.read(fr['lsda'], len(lsda))
                print(' LSDA object span', len(lsda), 'different offsets', [i for i in range(len(raw)) if raw[i] != lsda[i]])
                trace(a, row, rows, source, target, seen)
    if not control:
        assert {d for (_, d), (k, m) in seen.items() if k == "helper" and 'misses []' not in m} == {
            0x396fb20, 0x3b638e0}
        assert Counter(k for k, _ in seen.values()) == {
            'helper': 28, 'unresolved': 9, 'slot': 7, 'external or unavailable': 1}
    for (v, d), (kind, result) in sorted(seen.items(), key=lambda x: x[0][1]):
        print('edge', hex(d), kind, result, v)


def controls(doc):
    # The flag tests differ outside the Boolean domain on the two transfer paths.
    high = 1 << 63
    cases = (0, 1, high-1, high, high+1, high+2, 2*high-1)
    for cap in cases:
        allowed = (cap*2) % (1 << 64) != 0 and cap != high+1
        for flag in range(256):
            node = (int(cap != high+1) & flag) == 1 and cap not in (0, high)
            assert node == (allowed and flag & 1 == 1)
            assert (node != (allowed and flag != 0)) == (allowed and flag != 0 and flag % 2 == 0)
    print('guard controls', len(cases)*256, 'capacity/flag combinations')
    row = doc['rows'][doc['picked']['0x3aeef40']]
    field, ref = row['ops'][0]
    for bad in (field['offset']-1, len(body(row))-3):
        moved = dict(row, ops=[(dict(field, offset=bad), ref)] + row['ops'][1:])
        try:
            validate(moved)
        except AssertionError:
            continue
        raise AssertionError('accepted moved relocation')
    assert not R.refers(image, 0x3aeef40, 273, ('strings', [(PREFIX+b'OpenInterestCap with 2 elements').hex()]))
    print('rejected shifted and overrun relocation, wrong variant and reversed tables')


def stable(doc):
    # Path-dependent ThinLTO suffixes do not identify the monomorphization.
    import re
    text = json.dumps(doc, sort_keys=True, separators=(',', ':'))
    result = json.loads(re.sub(r'\.llvm\.\d+', '', text))
    assert len(result["rows"]) == len(doc["rows"])
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    for control, mode in enumerate(['range','control']):
        path = HERE/(mode+'.json')
        if args.build:
            records = stable(collect(args.build[control], control))
            if args.write:
                path.write_text(json.dumps(records, sort_keys=True, separators=(',', ':'))+'\n', encoding="utf-8")
            assert records == json.loads(path.read_text(encoding="utf-8"))
        print(mode)
        saved = json.loads(path.read_text(encoding="utf-8"))
        check(saved, control)
        if not control:
            controls(saved)
