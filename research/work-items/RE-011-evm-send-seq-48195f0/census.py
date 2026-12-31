"""RE-011 #3918. SendToEvmData byte reader, node 115."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research/work-items'
WINDOW_PREFIX = 'node115-evm-send-seq-'
old = runpy.run_path(str(ITEMS / 'RE-011-node115-evm-sealedblock-seq-1802490/verify.py'))
frames = runpy.run_path(str(ITEMS / 'RE-008-staking-byte-sequences/census.py'))
elf, sha, compare = old['elf'], old['sha'], old['compare_body']
CASES = {
    0x48195f0: ('SendToEvmData::visit_seq', 851, [(0x492a500, 0x492b55d)]),
}


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    src, ev = prefix + '/bodies.bin', prefix + '/census.json'
    windows = []
    for n, r in enumerate(records):
        a = r['start']
        windows.append(dict(
            id=WINDOW_PREFIX + f'{a:x}', target='node115', component='evm',
            label=f"evm {r['name']} ({a:#x})",
            start=a, end=r['end'], target_body_sha256=r['target_sha'],
            source=dict(path=src, encoding='binary', offset=r['source_offset'],
                        length=r['end'] - a, body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO reconstruction', evidence=ev,
            boundary_basis='Complete node 115 FDE, direct calls and equal-length post-ThinLTO STT_FUNC',
            relocations=dict(path=ev, pointer=['records', n, 'relocations'])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


def inspect(t, objects, a, case):
    name, size, callers = case
    for owner, call in callers:
        assert owner <= call <= t.fde[owner]-5 and t.read(call, 1) == b'\xe8'
        assert frames['rel'](t, call+1) == a
    tags = (name.split('::')[0], 'SeqDeserializer', 'visit_seq')
    (o, f), = [(o, f) for o in objects for f in o.funcs
               if len(f[1]) == size and all(tag in f[0] for tag in tags)]
    sym, b, fields, sec, pos = f
    assert pos == 0 and o.bytes(sec) == b and t.fde[a] == a+size
    target = t.read(a, size)
    dif, mask = compare(b, target, fields)
    frame = frames['unwind'](t, a, o, sec)
    refs, data, helpers, rels = {}, [], [], []
    for x, k, s, add in fields:
        d = frames['rel'](t, a+x)
        if d in refs:
            assert old["symbol_key"](o, refs[d]) == old["symbol_key"](o, s)
        refs[d] = s
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d,
                         object_symbol=old['symbol_key'](o, s)))
    expected = {0x64999f8, 0x64978f8, 0x47d2d20, 0x4e20150, 0x592afc0,
                0x649aa38, 0x64dfed0, 0x57a6f70, 0x44f07a, 0x4892290,
                0x4e20050, 0x649cef8, 0x64df520}
    assert set(refs) == expected
    assert len({r['object_symbol'] for r in rels}) == len(expected)

    def constant(obj, symbol, addr, n, pointer=None):
        owner, (j, start, _) = old['resolve'](objects, obj, symbol)
        raw = owner.bytes(j)[start:start+n]
        assert len(raw) == n and raw == t.read(addr, n)
        data.append(dict(address=addr, raw=raw.hex()))
        fields = [(x-start, r) for x, r in owner.relocs[j].items() if start <= x < start+n]
        if pointer is None:
            assert not fields
            return
        (x, (k, sub, add)), = fields
        assert x == pointer and k == 1 and add == 0
        next_addr = t.rel[addr+x]
        data[-1].update(pointer=x, destination=next_addr)
        return owner, sub, next_addr

    def code(obj, symbol, address):
        owner, fn = old['fn_at'](objects, obj, symbol)
        n = t.fde[address] - address
        changes, _ = compare(fn[1], t.read(address, n), fn[2])
        helpers.append(dict(address=address, symbol=fn[0], length=n,
                            raw_unequal=changes, body_sha256=sha(fn[1])))
        return owner, fn

    constant(o, refs[0x44f07a], 0x44f07a, 30)
    for addr, n, message in [
        (0x64999f8, 16, b'struct SendToEvmData with 5 elements'),
        (0x649cef8, 24, b'/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core/src/de/value.rs'),
    ]:
        owner, sub, dst = constant(o, refs[addr], addr, n, 0)
        assert int.from_bytes(t.read(addr+8, 8), 'little') == len(message)
        assert t.read(dst, len(message)) == message
        constant(owner, sub, dst, len(message))

    def table(obj, symbol, addr, callback, message):
        owner, sub, dst = constant(obj, symbol, addr, 32, 24)
        assert dst == callback
        owner, fn = code(owner, sub, dst)
        if message is None:
            assert not fn[2]
            return
        (x, k, literal, _), = fn[2]
        at = frames['rel'](t, dst+x)
        assert k == 2 and t.read(at, len(message)) == message
        constant(owner, literal, at, len(message))

    table(o, refs[0x64978f8], 0x64978f8, 0x5c4f180, None)
    table(o, refs[0x649aa38], 0x649aa38, 0x4d9c2f0, b'tuple struct Nonce')
    owner, fn = code(o, refs[0x592afc0], 0x592afc0)
    chain = {frames['rel'](t, 0x592afc0+x): s for x, _, s, _ in fn[2]}
    assert set(chain) == {0x64b5230, 0x64dfed0, 0x57a6f70, 0x44f07a, 0x4892290}
    table(owner, chain[0x64b5230], 0x64b5230, 0x59420d0, b'tuple struct DestinationChainId')
    constant(owner, chain[0x44f07a], 0x44f07a, 30)
    for dst in (0x47d2d20, 0x4e20150, 0x4e20050, 0x4892290, 0x57a6f70):
        code(o, refs[dst], dst)
    got = {0x64dfed0: 0x5c4f380, 0x64df520: 0x1681da0}
    assert 'Unexpected' in refs[0x64dfed0].name and 'panic_const_add_overflow' in refs[0x64df520].name
    assert all(t.rel[d] == dest and dest in t.fde for d, dest in got.items())
    for wrong in [b[:-1], bytes([b[0]^1])+b[1:], t.read(a+1, size)]:
        assert not frames['matches'](wrong, target, rels)
    for r in rels:
        assert not frames['matches'](b, target, [x for x in rels if x != r])
    print(f'{a:#x}..{a+size:#x} {name} raw={size-len(dif)}/{size} fields={len(fields)} '
          f'unmasked={size-len(mask)} diff=0 CFI={len(frame["cfi"])//2} helpers={len(helpers)}')
    return b, dict(start=a, end=a+size, name=name, callers=callers, symbol=sym,
                   source_body_sha256=sha(b), target_sha=sha(target), raw_unequal=dif,
                   relocations=rels, unwind=frame, constants=data, helpers=helpers, got=got)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    target = elf.Target()
    objects = [elf.Obj(p) for p in sorted(args.deps.glob('alt_evm_decode_bin-*.rcgu.o.rcgu.o'))]
    bodies, records = bytearray(), []
    for address, case in CASES.items():
        body, row = inspect(target, objects, address, case)
        row.update(source_offset=len(bodies))
        records.append(row)
        bodies.extend(body)
    report = (json.dumps(dict(target_sha256=elf.SHA, records=records), indent=2, sort_keys=True)+'\n').encode()
    for file, content in [('bodies.bin', bodies), ('census.json', report)]:
        if args.write:
            (HERE / file).write_bytes(content)
        assert (HERE / file).read_bytes() == content
        print(file, sha(content))
    print('PASS truncation, opcode flip, shifted start and every mask omission rejected')
