"""RE-011 #3918. Four linked byte rejection paths, node 115."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research/work-items'
WINDOW_PREFIX = 'node115-evm-system-seq-'
old = runpy.run_path(str(ITEMS / 'RE-011-node115-evm-sealedblock-seq-1802490/verify.py'))
frames = runpy.run_path(str(ITEMS / 'RE-008-staking-byte-sequences/census.py'))
elf, sha, compare = old['elf'], old['sha'], old['compare_body']
CASES = {
    0x18083c0: ('TransactionSignedWire::visit_seq', 359, [(0x1a2de80, 0x1a2ec5c)]),
    0x183ae60: ('SystemTxWire::visit_seq', 222, [(0x1be2370, 0x1be3604)]),
    0x2f8cc50: ('TransactionSignedWire::visit_seq (derived)', 585, [(0x306e0f0, 0x306eecc)]),
    0x26e5f50: ('TxKind::deserialize from u8', 271, [
        (0x17fdfb0, 0x17fe2ba), (0x17fe840, 0x17fec91), (0x17fedb0, 0x17ff129)]),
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
        if a == 0x26e5f50:
            windows[-1]['dependency'] = 'vendored-crates'
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


def imports(t):
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as stream:
        elf_file = elf.ELFFile(stream)
        rels = elf_file.get_section_by_name('.rela.dyn')
        symbols = elf_file.get_section(rels['sh_link'])
        for r in rels.iter_relocations():
            if r['r_info_type'] == 6:
                yield r['r_offset'], symbols.get_symbol(r['r_info_sym']).name


def inspect(t, objects, a, case):
    name, size, callers = case
    for owner, call in callers:
        assert owner <= call <= t.fde[owner]-5 and t.read(call, 1) == b'\xe8'
        assert frames['rel'](t, call+1) == a
    tags = ('TxKind', 'U8Deserializer') if a == 0x26e5f50 else (name.split('::')[0], 'SeqDeserializer', 'visit_seq')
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
    expected = {0x64dfed0, 0x2d49fb0, 0x44f07a, 0x18be120}
    if a == 0x2f8cc50:
        expected = {0x3d43350, 0x64627f0, 0x64624d0, 0x2f7fe90, 0x44f14e0,
                    0x4507f0, 0x64df508, 0x6473f88, 0x64df520}
    elif a == 0x18083c0:
        expected.update([0x641d150, 0x641ce90, 0x17fbb40, 0x642cc58, 0x642e2b8, 0x64df520, 0x298efd0])
    elif a == 0x183ae60:
        expected.update([0x641eef0, 0x641ce90, 0x17fbb40, 0x642cc58, 0x642e2b8, 0x64df520])
    else:
        expected.add(0x6436e70)
    assert set(refs) == expected

    if a in (0x18083c0, 0x2f8cc50):
        signature = 0x298efd0 if a == 0x18083c0 else 0x3d43350
        _, sig = old['fn_at'](objects, o, refs[signature])
        assert 'Signature' in sig[0] and t.fde[signature] - signature == 388
        helpers.append(dict(address=signature, symbol=sig[0], target_length=388,
                            candidate_length=len(sig[1]), candidate_hex=sig[1].hex(),
                            target_sha=sha(t.read(signature, 388))))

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

    if a == 0x2f8cc50:
        constant(o, refs[0x4507f0], 0x4507f0, 16)
        assert refs[0x64df508].name == 'memcpy'
        assert any(d == 0x64df508 and symbol == 'memcpy'
                   for d, symbol in imports(t))
    else:
        constant(o, refs[0x44f07a], 0x44f07a, 30)
    for addr, n, message in [
        (0x64627f0, 16, b'struct TransactionSignedWire with 2 elements'),
        (0x6473f88, 24, b'/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core/src/de/value.rs'),
        (0x641d150, 16, b'struct TransactionSignedWire with 2 elements'),
        (0x641eef0, 16, b'struct SystemTxWire with 3 elements'),
        (0x642e2b8, 24, b'/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core/src/de/value.rs'),
    ]:
        if addr in refs:
            owner, sub, dst = constant(o, refs[addr], addr, n, 0)
            assert int.from_bytes(t.read(addr+8, 8), 'little') == len(message)
            assert t.read(dst, len(message)) == message
            constant(owner, sub, dst, len(message))
    for addr, message in [(0x64624d0, None), (0x641ce90, None), (0x642cc58, b'enum TransactionWire'), (0x6436e70, b'option')]:
        if addr in refs:
            owner, sub, dst = constant(o, refs[addr], addr, 32, 24)
            owner, fn = code(owner, sub, dst)
            if message is None:
                assert not fn[2]
            else:
                (x, k, literal, _), = fn[2]
                at = frames['rel'](t, dst+x)
                assert k == 2 and t.read(at, len(message)) == message
                constant(owner, literal, at, len(message))
    for dst in (0x2f7fe90, 0x44f14e0, 0x17fbb40, 0x18be120, 0x2d49fb0):
        if dst in refs:
            code(o, refs[dst], dst)
    got = {d: t.rel[d] for d in (0x64dfed0, 0x64df520) if d in refs}
    assert all(d in t.fde for d in got.values())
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
    parser.add_argument('derived', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    target = elf.Target()
    objects = [elf.Obj(p) for p in sorted(args.deps.glob('alt_evm_decode_bin-*.rcgu.o.rcgu.o'))]
    derived = [elf.Obj(p) for p in sorted(args.derived.glob('alt_evm_decode_bin-*.rcgu.o.rcgu.o'))]
    bodies, records = bytearray(), []
    for address, case in CASES.items():
        body, row = inspect(target, derived if address == 0x2f8cc50 else objects, address, case)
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
