"""RE-011 #3918. Pretty JSON block serializers on node 115."""
import struct
import capstone
from functools import lru_cache
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research/work-items'
WINDOW_PREFIX = 'node115-evm-pretty-block-'
old = runpy.run_path(str(ITEMS / 'RE-011-node115-evm-sealedblock-seq-1802490/verify.py'))
frames = runpy.run_path(str(ITEMS / 'RE-008-staking-byte-sequences/census.py'))
elf, sha, compare = old['elf'], old['sha'], old['compare_body']
CASES = {
    0x4212780: ('Reth115Block', 968, [(0x434b440, 0x434b54c), (0x466b7f0, 0x466b862)]),
    0x44ef190: ('SealedBlock', 748, [(0x4212780, 0x42128ef)]),
    0x44f1570: ('SealedHeader', 754, [(0x44ef190, 0x44ef23a)]),
}


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    src, ev = prefix + '/bodies.bin', prefix + '/census.json'
    windows = []
    for n, r in enumerate(records):
        a = r['start']
        if a == 0x44ef190:
            # Already registered as node115-harness-rematch-05-44ef190.
            continue
        windows.append(dict(
            id=WINDOW_PREFIX + f'{a:x}', target='node115', component='evm',
            label=f"evm PrettyFormatter serialize {r['name']} ({a:#x})",
            start=a, end=r['end'], target_body_sha256=r['target_sha'],
            source=dict(path=src, encoding='binary', offset=r['source_offset'],
                        length=r['end'] - a, body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO reconstruction', evidence=ev,
            boundary_basis='Complete node 115 FDE, direct calls and equal-length post-ThinLTO STT_FUNC',
            relocations=dict(path=ev, pointer=['records', n, 'relocations'])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


@lru_cache(None)
def imported(section, kind, address, name):
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as stream:
        elf_file = elf.ELFFile(stream)
        rels = elf_file.get_section_by_name(section)
        symbols = elf_file.get_section(rels['sh_link'])
        return any(r['r_info_type'] == kind and r['r_offset'] == address and
                   symbols.get_symbol(r['r_info_sym']).name == name
                   for r in rels.iter_relocations())


rel = frames['rel']


def unwind(t, a, obj, section):
    # Both encodings here use sdata4 pcrel initial_location and LSDA.
    hdr = t.sec[".eh_frame_hdr"][0]
    row = hdr + 12 + 8 * t.starts.index(a)
    start, fde = struct.unpack("<ii", t.read(row, 8))
    fde += hdr
    assert start + hdr == a and rel(t, fde + 8) - 4 == a
    size = struct.unpack("<I", t.read(fde, 4))[0] + 4
    native = t.read(fde, size)
    assert native[16] in (0, 4) and struct.unpack_from("<I", native, 12)[0] == t.fde[a] - a

    eh, = [j for j, s in enumerate(obj.sections) if s.name == ".eh_frame"]
    x, = [x for x, (k, sym, add) in obj.relocs[eh].items()
          if k == 2 and sym["st_shndx"] == section and add == 0]
    data = obj.bytes(eh)
    length = struct.unpack_from("<I", data, x - 8)[0] + 4
    built = data[x - 8:x - 8 + length]
    assert native[16] == 4
    lsda = rel(t, fde + 17) - 4
    # The wrapper is last in its object. Four additional DW_CFA_nop bytes
    # align the record. Require exactly this difference and retain both.
    assert a == 0x4212780 and built[12:17] == native[12:17]
    assert built[21:] == native[21:] + bytes(4)
    k, sym, add = obj.relocs[eh][x + 9]
    j = sym["st_shndx"]
    assert k == 2 and sym["st_value"] + add == 0 and not obj.relocs.get(j)
    table = obj.bytes(j)
    assert table and table == t.read(lsda, len(table))
    return dict(fde=hex(fde), cfi=built[21:].hex(), object_fde=built.hex(), native_fde=native.hex(), lsda=hex(lsda), table=table.hex())


def select(objects, name):
    (o, f), = [(o, f) for o in objects for f in o.funcs
               if name+'$GT$9serialize' in f[0] or name+'$u20$as$u20$serde_core..ser..Serialize$GT$9serialize' in f[0]]
    return o, f


def inspect(t, objects, a, case):
    name, size, callers = case
    for owner, call in callers:
        assert owner <= call <= t.fde[owner]-5 and t.read(call, 1) == b'\xe8'
        assert frames['rel'](t, call+1) == a
        dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        ins = list(dis.disasm(t.read(owner, call+5-owner), owner))
        assert ins[-1].address == call and ins[-1].mnemonic == 'call'
    o, f = select(objects, name)
    sym, b, fields, sec, pos = f
    assert pos == 0 and o.bytes(sec) == b and t.fde[a] == a+size
    target = t.read(a, size)
    dif, mask = compare(b, target, fields)
    frame = (unwind if a == 0x4212780 else frames['unwind'])(t, a, o, sec)
    refs, helpers, rels = {}, [], []
    for x, k, s, add in fields:
        d = frames['rel'](t, a+x)
        if d in refs:
            assert old["symbol_key"](o, refs[d]) == old["symbol_key"](o, s)
        refs[d] = s
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d,
                         object_symbol=old['symbol_key'](o, s)))
    got = {0x64df520: 0x1681da0, 0x64df848: 0x1681e40}
    exact = {0x43bd910}
    if a == 0x4212780:
        got.update({0x64e22d0: 0x176b890, 0x64df4c0: 0x1680cab})
        exact.update({0x46708b0, 0x44ef190, 0x4232520})
        different = {0x430aad0: 'clone_block', 0x64e22d0: 'From', 0x4232570: 'BlockBody'}
        literals = {0x7c8b3a: b'Reth115'}
        locations = {0x6484888, 0x6484870}
        assert 0x63f0a50 in refs and refs[0x63f0a50].name == '_Unwind_Resume'
        assert t.read(0x63f0a50, 2) == bytes.fromhex('ff25')
        assert rel(t, 0x63f0a52) == 0x64ee178
        assert imported('.rela.plt', 7, 0x64ee178, '_Unwind_Resume')
    else:
        got[0x64df730] = 0x1680e60
        exact.add(0x4713ba0)
        literals = {0x7d3580: b'header', 0x7db8e6: b'internal error: entered unreachable code'}
        locations = {0x6493ad0, 0x648cff8, 0x648cfe0}
        if a == 0x44ef190:
            exact.update({0x44f1570, 0x44ed0d0})
            different = {}
            literals[0x459e94] = b'body'
        else:
            different = {0x3d3f8d0: 'BlockHash', 0x432a7f0: 'Header'}
            literals[0x459eb4] = b'hash'
    assert len({r['object_symbol'] for r in rels}) == len(refs)
    for r in rels:
        d = r['target']
        assert r['kind'] == (9 if d in got or d == 0x64df508 else 2 if d in literals or d in locations else 4)
    external = {0x64df508, 0x63f0a50} if a == 0x4212780 else {0x64df508}
    assert set(refs) == exact | set(different) | set(literals) | locations | set(got) | external
    assert 'panic_const_add_overflow' in refs[0x64df520].name
    assert 'panic_const_sub_overflow' in refs[0x64df848].name
    assert refs[0x64df508].name == 'memcpy'
    assert imported('.rela.dyn', 6, 0x64df508, 'memcpy')
    data = []
    for d, literal in sorted(literals.items()):
        obj, (i, off, _) = old['resolve'](objects, o, refs[d])
        assert obj.bytes(i)[off:off+len(literal)] == t.read(d, len(literal)) == literal
        data.append(dict(address=d, raw=literal.hex()))
    for d in sorted(locations):
        obj, (i, off, _) = old['resolve'](objects, o, refs[d])
        loc = obj.bytes(i)[off:off+24]
        assert loc == t.read(d, 24)
        kind, sub, add = obj.relocs[i][off]
        assert kind == 1 and add == 0
        obj, (i, off, _) = old['resolve'](objects, obj, sub)
        path = b'/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs'
        dst = t.rel[d]
        assert int.from_bytes(loc[8:16], 'little') == len(path)
        assert obj.bytes(i)[off:off+len(path)] == t.read(dst, len(path)) == path
        data.extend([dict(address=d, raw=loc.hex()), dict(address=dst, raw=path.hex())])

    def code(obj, symbol, address):
        owner, fn = old['fn_at'](objects, obj, symbol)
        n = t.fde[address] - address
        changes, _ = compare(fn[1], t.read(address, n), fn[2])
        helpers.append(dict(address=address, symbol=fn[0], length=n,
                            raw_unequal=changes, body_sha256=sha(fn[1])))
        return owner, fn

    for dst in sorted(exact | (set(got)-set(different))):
        owner, fn = code(o, refs[dst], got.get(dst, dst))
        if dst in CASES:
            assert (owner, fn) == select(objects, CASES[dst][0])
    for dst in sorted(different):
        assert different[dst] in old['symbol_key'](o, refs[dst])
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
                   source_body_sha256=sha(b), target_sha=sha(target), target_hex=target.hex(), raw_unequal=dif,
                   relocations=rels, unwind=frame, constants=data, helpers=helpers, got=got)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    target = elf.Target()
    objects = [elf.Obj(p) for p in sorted(args.deps.glob('evm_json_pretty_22eb100-*.rcgu.o'))]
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
