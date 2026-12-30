"""RE-005 #3912. SpotDeployAction field byte readers and SideMap array visitor."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy

import capstone

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
shared = runpy.run_path(str(PACKETS / "RE-005-i3912-json-action-readers/check.py"))
R, U, OBJ, frames, image, base = (shared[k] for k in ("R", "U", "OBJ", "frames", "image", "base"))
SIDE = 0x3b2d160
# size, FDE, parent, direct calls, object operand offsets, field tags 0..2
CASES = {
    SIDE: (699, 0x1239fd0, 0x3b3a5a0, [0x3b3b3fc, 0x3b3b420], [3677, 3713], []),
    0x3b558b0: (263, 0xe3b580, 0x3b2db30, [0x3b31532, 0x3b31544], [14854, 14872],
                ['token', 'maxSupply', 'noHyperliquidity']),
    0x3b55ad0: (147, 0xe3b5a8, 0x3b2db30, [0x3b31a1a, 0x3b31a29], [16110, 16125],
                ['spec', 'maxGas', 'fullName']),
    0x3b55b70: (273, 0xe3b5bc, 0x3b2db30, [0x3b31f74, 0x3b31f86], [17480, 17498],
                ['token', 'address', 'evmExtraWeiDecimals']),
}
EDGES = [0x646f498, 0x2f7fe90, 0x3d63760, 0x3a9c2d0, 0x3a9c2d0, 0x3d63760, 0x6473b80,
         0x2f7fe90, 0x3d63760, 0x646f498, 0x3b67750, 0x3d63760, 0x63f0a50, 0x64df4c0]
METHODS = {0x646f498: 0x38db7c0, 0x6473b80: 0x5c4ef80}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def collect(folder):
    control, = [x for n, x, _ in R.read_objects(folder / 'tuple')
                if 'SideMap' in n and 'visit_newtype_struct' in n and len(x) > 500]
    assert len(control) == 681
    folder = folder / 'array'
    fs = R.read_objects(folder)
    objects, unwind = defaultdict(list), {}
    for path in sorted(folder.glob('*.rcgu.o')):
        data = path.read_bytes()
        if not data.startswith(b'\x7fELF'):
            continue
        for n, x, ops in R.read_object(path)[0]:
            objects[n].append((x, [r for r, _ in ops]))
        if 'harness.alt_action_harness' in path.name:
            for n, x, _, cie, cfi, lsda in U.object_frames(OBJ.Object(data), {r[0] for r in CASES.values()}):
                unwind[n] = x, cie, cfi, lsda
    accepted, details = {}, {}
    for a, (size, _, _, _, offsets, _) in CASES.items():
        plen = 61899 if a == SIDE else 51484
        parent, = [f for f in fs if len(f[1]) == plen and 'SpotDeployAction' in f[0] and 'visit_enum' in f[0]]
        names = [v for q, (k, v) in parent[2] if q['offset'] in offsets and k == 'symbol' and q['kind'] == 4]
        assert len(names) == 2 and names[0] == names[1]
        fn, = [f for f in fs if f[0] == names[0]]
        n, x, ops = fn
        raw, cie, cfi, lsda = unwind[n]
        assert raw == x and len(x) == size
        accepted[a] = (fn, 'array' if a == SIDE else 'fields')
        details[hex(a)] = dict(cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex() if lsda else None,
                               target=R.digest(image.body(a)), parent=R.digest(parent[1]),
                               result=R.compare(x, image.body(a), [q for q, _ in ops]))
    n, _, ops = accepted[SIDE][0]
    data = shared['data_refs'](folder, n, [118, 432, 577])
    helpers = {}
    for q, (k, v) in ops:
        d = image.operand(SIDE, q['offset'])
        if k == 'data':
            raw, v = data[str(q['offset'])]
            assert image.at(d, 32).hex() == raw
            d = METHODS[d]
        elif d == 0x63f0a50:
            continue
        elif d == 0x64df4c0:
            d = image.pointers[d]
        (x, fields), = objects[v]
        helpers[hex(d)] = [R.short(v), x.hex(), fields]
    records, blob = R.records(image, accepted, b'')
    return dict(R.pack(records), details=details, tables=data, helpers=helpers,
                tuple_control=[len(control), R.digest(control)]), blob


def decode(code, key):
    # Static evaluation of this restricted cmp/branch/store grammar only.
    pc, tag, output = 0, None, {}
    for _ in range(len(code)):
        i = code[pc]
        pc += i.size
        if i.mnemonic == 'cmp':
            lhs, rhs = i.operands
            assert rhs.type == capstone.CS_OP_IMM
            if lhs.type == capstone.CS_OP_REG:
                assert i.reg_name(lhs.reg) == 'rdx'
                eq = len(key) == rhs.imm
            else:
                assert i.reg_name(lhs.mem.base) == 'rsi' and not lhs.mem.index and lhs.size == 1
                assert 0 <= lhs.mem.disp < len(key)
                eq = key[lhs.mem.disp] == rhs.imm
        elif i.mnemonic in ('je', 'jne', 'jmp'):
            if i.mnemonic == 'jmp' or (i.mnemonic == 'je') == eq:
                pc = i.operands[0].imm
        elif i.mnemonic == 'xor' and i.op_str == 'eax, eax':
            tag = 0
        elif i.mnemonic == 'mov' and i.op_str.startswith('al, '):
            tag = i.operands[1].imm
        elif i.op_str == 'byte ptr [rdi + 1], al':
            output[1] = tag
        elif i.op_str == 'byte ptr [rdi], 0':
            output[0] = 0
        else:
            assert i.mnemonic == 'ret' and output[0] == 0
            return output[1]
    raise AssertionError('unterminated field path')


def check(doc, blob):
    assert R.digest(R.NODE.read_bytes()) == R.SHA
    records = R.unpack(doc)
    assert R.SHA == doc['target_sha256'] and list(CASES) == [r['start'] for r in records]
    assert not R.reused(records) and len(blob) == 1382
    print(R.SHA, 'tuple control', doc['tuple_control'])
    assert doc['tuple_control'][0] == 681
    for r in records:
        a = r['start']
        size, fde, parent, sites, _, keys = CASES[a]
        fr, row = frames.get(a), doc['details'][hex(a)]
        assert fr['fde'] == fde and fr['size'] == size and image.ends[a] == r['end'] == a + size
        lsda = bytes.fromhex(row['lsda']) if row['lsda'] else None
        assert (len(lsda) == 48 if a == SIDE else lsda is None)
        assert U.compare(fr, frames.read, bytes.fromhex(row['cie']), bytes.fromhex(row['cfi']), lsda) == 0
        t, fields = image.body(a), r['relocations']
        x = blob[r['source_offset']:][:size]
        assert R.digest(x) == r['source_body_sha256'] and R.digest(t) == row['target']
        m = R.compare(x, t, fields)
        assert m == row['result'] and m['relocation_qualified']
        print(hex(a), hex(a + size), 'raw', m['raw_equal_bytes'], 'fixed', m['non_relocation_bytes'])
        for p in (0, size // 2, size - (5 if a == SIDE else 1)):
            bad = bytearray(x)
            bad[p] ^= 1
            assert not R.compare(bad, t, fields)['relocation_qualified']
        assert not U.same_text(x[:-1], bytes(size), t)
        assert [i.address for i in md.disasm(image.body(parent), parent)
                if i.mnemonic == 'call' and i.op_str == hex(a)] == sites
        if keys:
            assert r['basis'] == 'fields' and 'SpotDeployAction' in r['symbol'] and r['symbol'].endswith('11visit_bytes')
            assert x == t and not fields and not r['refers']
            code = {i.address: i for i in md.disasm(t, 0)}
            assert decode(code, b'') == 3
            for tag, key in enumerate(keys):
                raw = key.encode()
                assert decode(code, raw) == tag
                assert decode(code, raw[:-1]) == decode(code, raw + b'\0') == 3
                for p in range(len(raw)):
                    assert decode(code, raw[:p] + bytes([raw[p] ^ 1]) + raw[p+1:]) == 3
            print('tags', keys, 'other 3')
            continue
        assert r['basis'] == 'array' and 'SideMap' in r['symbol'] and r['symbol'].endswith('20visit_newtype_struct')
        assert [image.operand(a, q['offset']) for q in fields] == EDGES
        assert all(q['width'] == 4 and q['addend'] == -4 for q in fields)
        assert m['raw_equal_bytes'] == 648 and m['non_relocation_bytes'] == 643
        twins = [p for p, end in image.ends.items() if end - p == size and
                 R.compare(x, image.body(p), fields)['relocation_qualified']]
        assert sorted(twins) == [0x21d33b0, SIDE, 0x579e370]
        for p in twins:
            if p != a:
                assert image.operand(p, 242) != EDGES[3]
        for q, (k, v), dest in zip(fields, r['refers'], EDGES, strict=True):
            off = q['offset']
            if dest in METHODS:
                assert q['kind'] == 2 and k == 'data'
                raw, name = doc['tables'][str(off)]
                assert image.at(dest, 32).hex() == raw and METHODS[dest] == image.pointers[dest+24]
                dest, v = METHODS[dest], R.short(name)
            else:
                assert k == 'symbol'
                if dest == 0x64df4c0:
                    assert q['kind'] == 9 and image.pointers[dest] == 0x1680cab
                    dest = image.pointers[dest]
                else:
                    assert q['kind'] == 4 and t[off-1] == 0xe8
                if dest == 0x63f0a50:
                    assert v == '_Unwind_Resume'
                    continue
            name, body, rel = doc['helpers'][hex(dest)]
            assert v == name and R.compare(bytes.fromhex(body), image.body(dest), rel)['relocation_qualified']
        assert image.at(image.operand(0x38db7c0, 14), 20) == b'an array of length 2'
        assert t[20:23] == bytes.fromhex('803e14')
        changed = bytearray(x)
        changed[-1] ^= 1
        assert R.compare(changed, t, fields)['relocation_qualified']
        print('14 operand destinations', [hex(p) for p in EDGES])
    print('4 FDEs, 8 caller sites, CFI, LSDA, 7 helper bodies, array and field controls passed')


def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = 'node115-aw-spot-fields-array-'
    R.BASIS.update(fields='raw-equal field visitor, embedded byte tests and two SpotDeployAction calls',
                   array='SideMap array visitor, two SpotDeployAction calls and Expected formatter')
    assert R.register(image, R.unpack(doc)) == (4, 1382)
    pins = json.loads((R.ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))['evidence_sha256']
    for name in ('bodies.bin', 'comparison.json'):
        pins[R.REL + '/' + name] = R.digest((HERE / name).read_bytes())
    base['replace_windows'](R.ROOT, {}, pins)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path, metavar="BUILD")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    meta, data = HERE / "comparison.json", HERE / "bodies.bin"
    if args.build:
        doc, blob = collect(args.build)
        check(doc, blob)
        if args.write:
            meta.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
            data.write_bytes(blob)
        assert json.loads(meta.read_text(encoding="utf-8")) == doc and data.read_bytes() == blob
    else:
        doc = json.loads(meta.read_text(encoding="utf-8"))
        check(doc, data.read_bytes())
    if args.register:
        register(doc)
