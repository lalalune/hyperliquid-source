"""RE-011 #3918. Mempool and block context byte readers and cleanup, node 115."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research/work-items'
WINDOW_PREFIX = 'node115-evm-context-seq-'
old = runpy.run_path(str(ITEMS / 'RE-011-node115-evm-sealedblock-seq-1802490/verify.py'))
frames = runpy.run_path(str(ITEMS / 'RE-008-staking-byte-sequences/census.py'))
elf, sha, compare = old['elf'], old['sha'], old['compare_body']
CASES = {
    0x2f8e690: ('Mempool::visit_seq', 645, [(0x32a4460, 0x32a51e1)]),
    0x2fae280: ('BuildBlockContext::visit_seq', 947, [(0x315de10, 0x315ec19)]),
    0x393f740: ('BTreeMap::IntoIter::drop', 290, [(0x2f8e690, 0x2f8e8b1), (0x2fae280, 0x2fae55f)]),
    0x3d85960: ('drop_in_place<TransactionSigned>', 748, [
        (0x393f740, 0x393f7d0), (0x393f740, 0x393f81f),
        (0x458eff0, 0x458f0e0), (0x458eff0, 0x458f1b0), (0x458eff0, 0x458f1ff)]),
}


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    src, ev = prefix + '/bodies.bin', prefix + '/census.json'
    windows = []
    for n, r in enumerate(records):
        a = r['start']
        if a == 0x393f740:
            # Already registered as node115-core-vector-drain-393f740.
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
        if a == 0x3d85960:
            windows[-1]['dependency'] = 'rust-core'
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
    tags = (name.split('::')[0], 'SeqDeserializer', 'visit_seq')
    if a == 0x393f740:
        tags = ('IntoIter', 'Timed', 'Drop')
    if a == 0x3d85960:
        tags = ('drop_in_place', 'TransactionSigned')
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
    expected = {0x64624d0, 0x2f7fe90, 0x458eff0, 0x393f740, 0x6473f88,
                0x64df4a0, 0x64df520, 0x64df4c0, 0x63f0a50}
    if a == 0x2f8e690:
        expected.update([0x6462850, 0x35ff360, 0x3018190])
    else:
        expected.update([0x64642e0, 0x4210c50, 0x469b910, 0x3803550, 0x64df508, 0x3027640])
    if a == 0x393f740:
        expected = {0x3904b80, 0x64df4a0, 0x3d85960, 0x38f5400, 0x63f0a50, 0x64df4c0}
    if a == 0x3d85960:
        expected = {0x7bda20, 0x64df4a0, 0x3d93690, 0x3d93750, 0x7be329, 0x647a7d0,
                    0x64df6b8, 0x64df4c0, 0x63f0a50}
    assert set(refs) == expected
    assert refs[0x63f0a50].name == '_Unwind_Resume'
    assert t.read(0x63f0a50, 2) == bytes.fromhex('ff25')
    assert frames['rel'](t, 0x63f0a52) == 0x64ee178
    assert imported('.rela.plt', 7, 0x64ee178, '_Unwind_Resume')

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

    if 0x64df508 in refs:
        assert refs[0x64df508].name == 'memcpy'
        assert imported('.rela.dyn', 6, 0x64df508, 'memcpy')
    for addr, n, message in [
        (0x6462850, 16, b'struct Mempool with 2 elements'),
        (0x64642e0, 16, b'struct BuildBlockContext with 3 elements'),
        (0x647a7d0, 24, b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sys/sync/once/futex.rs'),
        (0x6473f88, 24, b'/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core/src/de/value.rs'),
    ]:
        if addr in refs:
            owner, sub, dst = constant(o, refs[addr], addr, n, 0)
            assert int.from_bytes(t.read(addr+8, 8), 'little') == len(message)
            assert t.read(dst, len(message)) == message
            constant(owner, sub, dst, len(message))
    if 0x64624d0 in refs:
        owner, sub, dst = constant(o, refs[0x64624d0], 0x64624d0, 32, 24)
        assert dst == 0x5c4f180 and not code(owner, sub, dst)[1][2]
    if 0x7bda20 in refs:
        message = b'internal error: entered unreachable code: invalid Once state'
        assert t.read(0x7be329, len(message)) == message
        constant(o, refs[0x7be329], 0x7be329, len(message))
        table = refs[0x7bda20]['st_shndx']
        assert o.bytes(table) == bytes(16) and set(o.relocs[table]) == {0, 4, 8, 12}
        raw = t.read(0x7bda20, 16)
        slots = []
        for x in range(0, 16, 4):
            kind, symbol, add = o.relocs[table][x]
            assert kind == 2 and symbol['st_shndx'] == sec and symbol['st_value'] == 0
            offset = add - x
            assert 0 <= offset < size
            assert 0x7bda20 + int.from_bytes(raw[x:x+4], 'little', signed=True) == a + offset
            slots.append(a + offset)
        data.append(dict(address=0x7bda20, raw=raw.hex(), slots=slots))
    for dst in (0x2f7fe90, 0x35ff360, 0x3018190, 0x4210c50, 0x469b910, 0x3803550, 0x3027640,
                0x458eff0, 0x393f740, 0x3d85960, 0x38f5400, 0x3d93690):
        if dst in refs:
            code(o, refs[dst], dst)
    for dst in (0x3904b80, 0x3d93750):
        if dst not in refs:
            continue
        _, fn = old['fn_at'](objects, o, refs[dst])
        n = t.fde[dst] - dst
        helper_mask = {i for x, *_ in fn[2] for i in range(x, x+4)}
        raw = t.read(dst, n)
        diff = [i for i, (u, v) in enumerate(zip(fn[1], raw)) if u != v and i not in helper_mask]
        assert diff or n != len(fn[1])
        helpers.append(dict(address=dst, symbol=fn[0], target_length=n, target_sha=sha(raw),
                            candidate_length=len(fn[1]), candidate_hex=fn[1].hex(),
                            candidate_fields=sorted(helper_mask), unequal_shared_prefix=diff))
    got = {0x64df4a0: 0x635de30, 0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab}
    got[0x64df6b8] = 0x1680e80
    got = {slot: va for slot, va in got.items() if slot in refs}
    for slot, target_va in got.items():
        assert t.rel[slot] == target_va and target_va in t.fde
    assert refs[0x64df4a0].name == '_rjem_sdallocx'
    if 0x64df520 in refs:
        assert 'panic_const_add_overflow' in refs[0x64df520].name
    if 0x64df6b8 in refs:
        assert 'panic_fmt' in refs[0x64df6b8].name
    assert 'panic_in_cleanup' in refs[0x64df4c0].name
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
