"""RE-001 #3906. Map call sites, newtype names and fixed hash widths."""
import argparse
import json
import re
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-008-staking-proposal-key')
import verify as key
sys.path.insert(0, 'tools')
import byte_progress

H256, H160 = 0x2f52fa0, 0x2f6a7d0
DEPLOYER = 0x2f59670
CALLERS = {
    DEPLOYER: [(0x373f550, 0x373f6a5, 0x373f683, 0x7c86b3, 'OutcomeDeployer')],
    H256: [(0x3752630, 0x3752726, 0x3752712, 0x7d22b4, 'BridgeValidator'),
           (0x3756bd0, 0x3756cec, 0x3756cda, 0x7c66f7, 'L1Hash'),
           (0x3764c00, 0x3764ce2, 0x3764cd0, 0x459370, 'L1TxHash')],
    H160: [(0x375ffd0, 0x37600c3, 0x37600a1, 0x7c80a4, 'Address')],
}
PLAN = {
    H256: (847, 32, (0x54, 0x2b0), [0x70, 0x135, 0x171, 0x1a6, 0x2cc], 0x649b9c),
    DEPLOYER: (1008, 20, (0x5b,), [0x74, 0x18f, 0x1c6, 0x1f6, 0x213, 0x342], 0x64afa8),
    H160: (821, 20, (0x55, 0x283), [0x6e, 0x10b, 0x14c, 0x17c, 0x29c], 0x64ec70),
}


def jump_table(t, a, obj, sec, sym, dst, ops):
    i, start, _ = obj.referent(sym, 0)
    assert start == 0 and obj.bytes(i) == bytes(72)
    assert sorted(obj.relocs[i]) == list(range(0, 72, 4))
    labels = []
    for x, (k, branch, add) in sorted(obj.relocs[i].items()):
        assert k == 2 and branch['st_shndx'] == sec
        dest = a + branch['st_value'] + add - x
        assert dest in ops
        labels.append(dest)
    placed = struct.pack('<18i', *(v-dst for v in labels))
    assert placed == t.read(dst, 72)
    return labels


def objects(folder):
    paths = sorted(folder.glob('proposal_key.proposal_key.*.rcgu.o'))
    assert paths
    return {f[0]: (o, f) for o in map(key.state.Obj, paths) for f in o.funcs}


def reader(funcs, text):
    tag = str(len(text))+text
    pair, = [p for name, p in funcs.items() if re.search(r'(?<!\d)' + re.escape(tag), name) and '26deserialize_newtype_struct' in name
             and '13ReadRefReader' in name]
    return pair


def signed(t, funcs, name):
    assert '7Address' in name and '8visit_i8' in name
    visit, method, vtable = 0x41e08c0, 0x4229310, 0x6483518
    obj, (_, body, fields, _, _) = funcs[name]
    assert len(body) == t.fde[visit]-visit == 114
    assert key.visitors.matches(body, t.read(visit, 114), key.masks(fields, body))
    assert [key.visitors.rel(t, visit+x) for x, *_ in fields] == [
        vtable, 0x64dfed0, 0x452a050, 0x44f07a, 0x3046740]
    assert t.rel[0x64dfed0] == 0x5c4f380 and t.rel[vtable+24] == method
    i, p, _ = obj.referent(fields[0][2], 0)
    assert p == 0 and obj.bytes(i) == t.read(vtable, 32) == struct.pack('<4Q', 0, 0, 1, 0)
    kind, fmt, add = obj.relocs[i][24]
    assert (kind, add) == (1, 0) and '8Expected3fmt' in fmt.name
    owner, (_, code, rels, _, _) = funcs[fmt.name]
    assert len(code) == t.fde[method]-method == 25
    assert key.visitors.matches(code, t.read(method, 25), key.masks(rels, code))
    (x, k, text, z), = rels
    assert (x, k, z) == (14, 2, -4) and key.visitors.rel(t, method+x) == 0x4658cd
    j, p, _ = owner.referent(text, 0)
    assert owner.bytes(j)[p:p+20] == t.read(0x4658cd, 20) == b'tuple struct Address'
    print('signed visitor', hex(visit), hex(vtable), hex(method), key.sha(body), key.sha(code))


def measure(t, a, funcs, offset):
    n, length, stores, expected, table = PLAN[a]
    assert t.fde[a] == a+n
    native = t.read(a, n)
    ops = key.tracker.instructions(t, a)
    assert [i.address+i.size-4-a for i in ops.values() if i.mnemonic == 'call' or 'rip' in i.op_str] == expected
    assert b'_ExtStru' in native[:40] and b'ct' in native[:48]
    for pos in stores:
        assert native[pos:pos+9] == bytes.fromhex('48c7442450' if a == DEPLOYER else '48c7442440')+struct.pack('<I', length)
    targets = [0x32e36c0, 0x64622f0, 0x64622f0, table, 0x3fbbb50]
    if a == DEPLOYER:
        targets[-1:] = [0x64622f0, 0x41e08c0]
    witnesses = []
    for caller, pc, size, literal, text in CALLERS[a]:
        ins = key.tracker.instructions(t, caller)
        assert ins[pc].bytes[0] == 0xe8 and key.visitors.rel(t, pc+1) == a
        assert ins[size].mnemonic == 'mov' and int(ins[size].op_str.split(', ')[1], 0) == len(text)
        assert ins[size].op_str.startswith('ecx, ') and len(text) != 10
        assert ins[pc-7].op_str.startswith('rdx, [rip') and key.visitors.rel(t, pc-4) == literal
        assert t.read(literal, len(text)) == text.encode()
        obj, (name, body, fields, section, start) = reader(funcs, text)
        assert len(body) == n and start == 0 and [x for x, *_ in fields] == expected
        rows = key.masks(fields, body)
        placed = bytearray(body)
        for row, (x, k, s, add), dest in zip(rows, fields, targets, strict=True):
            assert key.visitors.rel(t, a+x) == dest
            if k == 4:
                if dest == 0x41e08c0:
                    signed(t, funcs, s.name)
                else:
                    assert 'deserialize_check_len' in s.name
            elif dest == table:
                assert k == 2
                labels = jump_table(t, a, obj, section, s, dest, ops)
            else:
                assert k == 2
                key.data(t, a, obj, section, s, dest, ops)
            struct.pack_into('<i', placed, x, dest+add-a-x)
        assert placed == native
        frame = key.unwind(t, a, obj, section)
        witnesses.append(dict(caller=caller, end=t.fde[caller], site=pc, literal=literal,
                              key=text, symbol=name, body_sha256=key.sha(body)))
        print(hex(caller), hex(pc), ins[pc].bytes.hex(), hex(literal), text, key.sha(body))
    assert len({w['body_sha256'] for w in witnesses}) == 1
    assert len({w['symbol'] for w in witnesses}) == len(witnesses)
    stats = byte_progress.compare(body, native, rows)
    assert stats['relocation_qualified']
    for shift in (-1, 1):
        assert not key.visitors.matches(body, t.read(a+shift, n), rows)
    assert not key.visitors.matches(body[:-1], native, rows)
    for i in range(len(rows)):
        assert not key.visitors.matches(body, native, rows[:i]+rows[i+1:])
    masked = {x+j for x in expected for j in range(4)}
    for i in range(n):
        bad = placed.copy()
        bad[i] ^= 1
        assert bad != native and key.visitors.matches(body, bad, rows) == (i in masked)
    print(hex(a), n, stats['raw_equal_bytes'], stats['equal_non_relocation_bytes'], frame['fde'])
    return body, dict(start=a, end=a+n, component='foundation', dependency='vendored-crates',
                      symbol='rmp-serde deserialize_newtype_struct, '+str(length)+' bytes, '+
                             ' / '.join(w['key'] for w in witnesses),
                      mangled=name, offset=offset, relocations=rows, bindings=targets,
                      labels=labels, witnesses=witnesses, unwind=frame, body_sha256=key.sha(body),
                      target_body_sha256=key.sha(native), placed_sha256=key.sha(placed), **stats)


def run(t, folder):
    funcs = objects(folder)
    pool, windows, controls = b'', [], []
    for a in PLAN:
        body, row = measure(t, a, funcs, len(pool))
        if a == H160:
            windows.append(row)
            pool += body
        else:
            # Compare to the earlier unplaced H256 and placed deployer witnesses.
            n = len(body)
            if a == H256:
                prior = HERE.parent / 'RE-008-staking-proposal-key/bodies.bin'
                assert prior.read_bytes()[:n] == body
            else:
                prior = HERE.parent / 'RE-010-dex-deployer-edges/bodies.bin'
                assert prior.read_bytes()[17:17+n] == t.read(a, n)
                assert key.sha(t.read(a, n)) == row['placed_sha256']
            row.pop('offset')
            controls.append(row)
    # Different names can retain the same width. A nested wrapper is a separate case.
    wrapped = reader(funcs, 'ShortDeployer')[1][1]
    assert len(wrapped) == 989 and t.fde[0x2f59670]-0x2f59670 == 1008
    assert t.read(0x373f6a5, 1) == b"\xe8" and key.visitors.rel(t, 0x373f6a1) == 0x7c86b3
    assert key.visitors.rel(t, 0x373f6a6) == 0x2f59670
    assert t.read(0x7c86b3, 15) == b'OutcomeDeployer'
    print('nested miss', len(wrapped), 1008, key.sha(wrapped))
    children = []
    for index, dst in [(0, 0x32e36c0), (4, 0x3fbbb50)]:
        names = {reader(funcs, text)[1][2][index][2].name
                 for a, group in CALLERS.items() if index == 0 or a != DEPLOYER for *_, text in group}
        name, = names
        detail = key.helper(t, funcs, name, dst)
        children.append((dst, detail['source_sha256'], detail['target_sha256']))
        print(hex(dst), detail['source_bytes'], detail['target_bytes'], detail['masked_equal'])
    return pool, dict(target_sha256=key.state.SHA, windows=windows, windows_total=len(windows),
                      bytes_total=len(pool), raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows),
                      children=children, prior_controls=controls)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert __debug__ and not args.dirs[0].samefile(args.dirs[1])
    t = key.state.Target()
    print('node115', key.state.SHA)
    body, doc = run(t, args.dirs[0])
    assert (body, doc) == run(t, args.dirs[1])
    for name, blob in [('bodies.bin', body), ('census.json', json.dumps(doc, indent=2).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(blob)
        assert (HERE / name).read_bytes() == blob
        print(name, key.sha(blob))
