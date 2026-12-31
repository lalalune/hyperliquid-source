"""RE-011 #3918. HyperEvm, block context and internal block body cleanup, node 115."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research/work-items'
WINDOW_PREFIX = 'node115-evm-hyper-drop-'
old = runpy.run_path(str(ITEMS / 'RE-011-node115-evm-sealedblock-seq-1802490/verify.py'))
frames = runpy.run_path(str(ITEMS / 'RE-008-staking-byte-sequences/census.py'))
elf, sha, compare = old['elf'], old['sha'], old['compare_body']
CASES = {
    0x3b6b4e0: ('SeqAccess::next_element_seed<EvmBlock>', 405, [(0x2fc0e20, 0x2fc0f6e)]),
    0x3030f20: ('drop_in_place<HyperEvm>', 859, [(0x33b8530, 0x33bc01d), (0x33b8530, 0x33bc146)]),
    0x302b550: ('drop_in_place<BuildBlockContext>', 316, [
        (0x3030f20, 0x3030f86), (0x3030f20, 0x3030f92), (0x3030f20, 0x30311a0), (0x3030f20, 0x30311ac),
        (0x2fc0e20, 0x2fc14f7), (0x2fc0e20, 0x2fc1504), (0x2fc0e20, 0x2fc1c9e), (0x2fc0e20, 0x2fc1cc8)]),
    0x3016d70: ('drop_in_place<BlockBody>', 446, [
        (0x3030f20, 0x3030f7a), (0x3030f20, 0x3031194), (0x302b550, 0x302b642)]),
}


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    src, ev = prefix + '/bodies.bin', prefix + '/census.json'
    windows = []
    for n, r in enumerate(records):
        a = r['start']
        if a == 0x3016d70:
            # Already registered as node115-dcopy-3016d70.
            continue
        windows.append(dict(
            id=WINDOW_PREFIX + f'{a:x}', target='node115', component='evm',
            label=f"evm {r['name']} ({a:#x})",
            start=a, end=r['end'], target_body_sha256=r['target_sha'],
            source=dict(path=src, encoding='binary', offset=r['source_offset'],
                        length=r['end'] - a, body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO reconstruction', evidence=ev,
            boundary_basis='Complete node 115 FDE, direct calls and equal-length post-ThinLTO STT_FUNC',
            relocations=dict(path=ev, pointer=['records', n, 'relocations'])))
        windows[-1]['dependency'] = 'vendored-crates' if a == 0x3b6b4e0 else 'rust-core'
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


def imported(section, kind, address, name):
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as stream:
        elf_file = elf.ELFFile(stream)
        rels = elf_file.get_section_by_name(section)
        symbols = elf_file.get_section(rels['sh_link'])
        return any(r['r_info_type'] == kind and r['r_offset'] == address and
                   symbols.get_symbol(r['r_info_sym']).name == name
                   for r in rels.iter_relocations())


def inspect(t, objects, a, case):
    name, size, callers = case
    for owner, call in callers:
        assert owner <= call <= t.fde[owner]-5 and t.read(call, 1) == b'\xe8'
        assert frames['rel'](t, call+1) == a
    if a == 0x3b6b4e0:
        tags = ('SeqDeserializer', 'next_element_seed', '8EvmBlockE')
        (o, f), = [(o, f) for o in objects for f in o.funcs if all(tag in f[0] for tag in tags)
                   and 'Option' not in f[0]]
    else:
        # Select all three definitions in the CGU holding the non-internalized
        # HyperEvm drop. Imported copies elsewhere are not additional windows.
        (o, _), = [(o, f) for o in objects for f in o.funcs
                        if 'drop_in_place' in f[0] and f[0].endswith('8HyperEvmEBK_')]
        ty = name.split('<')[1][:-1]
        f, = [f for f in o.funcs if 'drop_in_place' in f[0] and f[0].endswith(ty+'EBK_')]
    sym, b, fields, sec, pos = f
    assert pos == 0 and o.bytes(sec) == b and t.fde[a] == a+size
    target = t.read(a, size)
    dif, mask = compare(b, target, fields)
    frame = frames['unwind'](t, a, o, sec)
    refs, helpers, rels = {}, [], []
    for x, k, s, add in fields:
        d = frames['rel'](t, a+x)
        if d in refs:
            assert old["symbol_key"](o, refs[d]) == old["symbol_key"](o, s)
        refs[d] = s
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d,
                         object_symbol=old['symbol_key'](o, s)))
    exact = {
        0x3b6b4e0: {0x43f9100},
        0x3030f20: {0x3016d70, 0x302b550, 0x458ffd0, 0x30291f0, 0x3032560, 0x30330f0, 0x3005bb0},
        0x302b550: {0x458eff0, 0x393f740, 0x3016d70, 0x302f920},
        0x3016d70: {0x3d85960, 0x30305f0},
    }[a]
    different = {0x3936850, 0x392d9f0, 0x3905690} if a == 0x3030f20 else set()
    data = []
    if a == 0x3b6b4e0:
        different = {0x30461f0, 0x64e25a8}
        assert set(refs) == exact | different | {0x64df508, 0x6473f88, 0x64df520}
        assert 'try_from' in refs[0x64e25a8].name and 'custom' in refs[0x30461f0].name
        assert refs[0x64df508].name == 'memcpy'
        assert imported('.rela.dyn', 6, 0x64df508, 'memcpy')
        assert 'panic_const_add_overflow' in refs[0x64df520].name
        got = {0x64e25a8: 0x41d5d90, 0x64df520: 0x1681da0}
        obj, (sec, off, _) = old['resolve'](objects, o, refs[0x6473f88])
        loc = obj.bytes(sec)[off:off+24]
        assert loc == t.read(0x6473f88, 24)
        kind, sub, add = obj.relocs[sec][off]
        assert kind == 1 and add == 0
        obj, (sec, off, _) = old['resolve'](objects, obj, sub)
        path = b'/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core/src/de/value.rs'
        dst = t.rel[0x6473f88]
        assert int.from_bytes(loc[8:16], 'little') == len(path)
        assert obj.bytes(sec)[off:off+len(path)] == t.read(dst, len(path)) == path
        data = [dict(address=0x6473f88, raw=loc.hex()), dict(address=dst, raw=path.hex())]
    else:
        got = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}
        assert refs[0x64df4a0].name == '_rjem_sdallocx'
        assert 'panic_in_cleanup' in refs[0x64df4c0].name
        assert set(refs) == exact | different | {*got, 0x63f0a50}
        assert refs[0x63f0a50].name == '_Unwind_Resume'
        assert t.read(0x63f0a50, 2) == bytes.fromhex('ff25')
        assert frames['rel'](t, 0x63f0a52) == 0x64ee178
        assert imported('.rela.plt', 7, 0x64ee178, '_Unwind_Resume')
    assert len({r['object_symbol'] for r in rels}) == len(refs)
    for r in rels:
        d = r['target']
        assert r['kind'] == (9 if d in got or d == 0x64df508 else 2 if d == 0x6473f88 else 4)

    def code(obj, symbol, address):
        owner, fn = old['fn_at'](objects, obj, symbol)
        n = t.fde[address] - address
        changes, _ = compare(fn[1], t.read(address, n), fn[2])
        helpers.append(dict(address=address, symbol=fn[0], length=n,
                            raw_unequal=changes, body_sha256=sha(fn[1])))
        return owner, fn

    for dst in sorted(exact):
        owner, fn = code(o, refs[dst], dst)
        if dst in CASES:
            assert owner is o and fn[0].endswith(CASES[dst][0].split('<')[1][:-1]+'EBK_')
    for dst in sorted(different):
        _, fn = old['fn_at'](objects, o, refs[dst])
        dst = got.get(dst, dst)
        n = t.fde[dst] - dst
        helper_mask = {i for x, *_ in fn[2] for i in range(x, x+4)}
        raw = t.read(dst, n)
        diff = [i for i, (u, v) in enumerate(zip(fn[1], raw)) if u != v and i not in helper_mask]
        assert diff or n != len(fn[1])
        helpers.append(dict(address=dst, symbol=fn[0], target_length=n, target_sha=sha(raw),
                            candidate_length=len(fn[1]), candidate_hex=fn[1].hex(),
                            candidate_fields=sorted(helper_mask), unequal_shared_prefix=diff))
    for slot, target_va in got.items():
        assert t.rel[slot] == target_va and target_va in t.fde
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
