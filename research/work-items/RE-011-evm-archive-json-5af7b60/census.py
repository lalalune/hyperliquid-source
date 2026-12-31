"""RE-011 #3918 | Compact and pretty Reth115 writers. MIT, static only."""
import argparse
import json
from pathlib import Path
import runpy

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
shared = runpy.run_path(str(HERE.parent / 'RE-011-evm-pretty-4212780/census.py'))
elf, old, sha, rel = (shared[k] for k in ('elf', 'old', 'sha', 'rel'))
WINDOW_PREFIX = 'node115-evm-archive-json-'
CASES = {
    0x5af7b60: ('PrettyFormatter', 1129, [(0x507d8e0, 0x507d952, 'call'), (0x547fd60, 0x547fe6c, 'call')]),
    0x5af7fd0: ('CompactFormatter', 746, [(0x507c540, 0x507c5fa, 'jmp')]),
}
GOT = {0x64e22d0: 0x176b890, 0x64df4c0: 0x1680cab, 0x64df730: 0x1680e60,
       0x64df520: 0x1681da0, 0x64e0b08: 0x5c54800}
DATA = {0x93e49a: b'Reth115', 0x93ede9: b'header', 0x459e94: b'body',
        0x91c251: b'internal error: entered unreachable code'}
LOCATIONS = {0x64a1eb8, 0x64bcba8}
PATH = b'/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs'
COMMON = {0x5ba73c0: 'clone_block', 0x176b890: '4from', 0x5963a10: 'do_reserve_and_handle',
          0x50a3510: 'format_escaped_str_contents', 0x5b1c460: 'BlockBody', 0x5b1c3a0: 'EvmBlock',
          0x1680cab: 'panic_in_cleanup'}
EXTRA = {
    0x5af7b60: {0x510d230: 'serialize_key', 0x5b63d50: 'SealedHeader', 0x5b5f2d0: 'BlockBody',
                0x5b56530: 'end_object', 0x1681da0: 'panic_const_add_overflow', 0x1680e60: '5panic'},
    0x5af7fd0: {0x509ad90: 'serialize_entry', 0x509b080: 'serialize_entry', 0x5c54800: '6syntax'},
}
MISMATCHES = {0x5ba73c0, 0x176b890, 0x5b1c460, 0x5b63d50, 0x5b5f2d0}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    src, ev = base + '/bodies.bin', base + '/census.json'
    windows = []
    for i, r in enumerate(records):
        a = r['start']
        windows.append(dict(
            id=WINDOW_PREFIX + f'{a:x}', component='evm', target='node115',
            label=f"EVM Reth115 block {r['name']} writer ({a:#x})",
            start=a, end=r['end'], target_body_sha256=r['target_sha'],
            source=dict(path=src, encoding='binary', offset=r['source_offset'],
                        length=r['end']-a, body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO reconstruction', evidence=ev,
            boundary_basis='Complete #115 FDE with caller edge, equal STT_FUNC extent, CFI and LSDA',
            relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


def helper(t, objects, o, symbol, dest, token):
    owner, (sec, off, _) = old['resolve'](objects, o, symbol)
    aliases = [f for f in owner.funcs if f[3:] == (sec, off)]
    assert len(aliases) == (2 if dest == 0x50a3510 else 1)
    assert all(f[1:] == aliases[0][1:] for f in aliases)
    assert all(token in f[0] for f in aliases)
    if len(aliases) > 1:
        assert symbol.name in [f[0] for f in aliases]
    _, b, fields, _, _ = aliases[0]
    raw = t.read(dest, t.fde[dest]-dest)
    row = dict(address=dest, symbols=[f[0] for f in aliases], target_length=len(raw),
               target_sha=sha(raw), candidate_length=len(b), candidate_sha=sha(b))
    if dest in MISMATCHES:
        assert len(b) != len(raw)
    else:
        diff, _ = shared['compare'](b, raw, fields)
        row.update(raw_unequal=diff, fields=[x for x, *_ in fields])
    return row


def constant(t, objects, o, symbol, d):
    obj, (sec, off, _) = old['resolve'](objects, o, symbol)
    if d in DATA:
        literal = DATA[d]
        actual = obj.bytes(sec)[off:off+len(literal)]
        if actual != literal or actual != t.read(d, len(actual)):
            raise ValueError(f'literal mismatch at {d:#x}: {actual!r}')
        return dict(address=d, raw=actual.hex())
    assert d in LOCATIONS
    value = obj.bytes(sec)[off:off+24]
    assert value == t.read(d, 24) and int.from_bytes(value[8:16], 'little') == len(PATH)
    kind, sub, addend = obj.relocs[sec][off]
    assert kind == 1 and addend == 0
    owner, (i, p, _) = old['resolve'](objects, obj, sub)
    assert owner.bytes(i)[p:p+len(PATH)] == PATH == t.read(t.rel[d], len(PATH))
    return dict(address=d, raw=value.hex(), path=PATH.decode(), path_va=t.rel[d])


def inspect(t, objects, a, offset):
    name, size, callers = CASES[a]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for parent, site, op in callers:
        assert parent <= site <= t.fde[parent]-5
        ins = list(md.disasm(t.read(parent, site+5-parent), parent))
        assert ins[-1].address == site and ins[-1].mnemonic == op and ins[-1].size == 5
        assert ins[-1].operands[0].imm == a
    (o, f), = [(o, f) for o in objects for f in o.funcs
               if 'Reth115Block$GT$9serialize' in f[0] and len(f[1]) == size]
    sym, b, fields, sec, pos = f
    assert pos == 0 and b == o.bytes(sec) and a + size == t.fde[a]
    assert t.starts.count(a) == 1 and t.read(a+size, 1) == b'\xcc'
    raw = t.read(a, size)
    diff, mask = shared['compare'](b, raw, fields)
    frame = shared['frames']['unwind'](t, a, o, sec)
    instructions = list(md.disasm(raw, a))
    assert sum(i.size for i in instructions) == size
    ends = {i.address + i.size - a: i for i in instructions}
    calls = COMMON | EXTRA[a]
    refs, helpers, data, rels = {}, {}, [], []
    for x, k, s, add in fields:
        d = rel(t, a+x)
        i = ends[x+4]
        if k == 4:
            assert i.mnemonic == 'call' and i.imm_size == 4 and i.operands[0].imm == d
        else:
            assert i.disp_size == 4 and i.address+i.size+i.disp == d and 'rip' in i.op_str
            assert i.mnemonic in (('mov', 'call') if k == 9 else ('lea',))
        key = old['symbol_key'](o, s)
        assert refs.setdefault(d, key) == key
        if k == 2:
            data.append(constant(t, objects, o, s, d))
        elif d == 0x64df508:
            assert k == 9 and key == 'memcpy' and shared['imported']('.rela.dyn', 6, d, key)
        elif d == 0x63f0a50:
            assert k == 4 and key == '_Unwind_Resume' and t.read(d, 2) == b'\xff\x25'
            assert rel(t, d+2) == 0x64ee178 and shared['imported']('.rela.plt', 7, 0x64ee178, key)
        else:
            assert k == (9 if d in GOT else 4)
            dst = GOT.get(d, d)
            if k == 9:
                assert t.rel[d] == dst
            if dst not in helpers:
                helpers[dst] = helper(t, objects, o, s, dst, calls[dst])
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d, object_symbol=key))
    pretty = a == 0x5af7b60
    assert len(refs) == len(set(refs.values())) and set(helpers) == set(calls)
    assert 0x63f0a50 in refs and (0x64df508 in refs) == pretty
    assert [v['address'] for v in data] == (list(DATA)+sorted(LOCATIONS) if pretty else list(DATA)[:3])
    assert len(fields) == (33 if pretty else 22)
    matches = shared['frames']['matches']
    for bad in (b[:-1], b+b'\0', t.read(a+1, size)):
        assert not matches(bad, raw, rels)
    for r in rels:
        assert not matches(b, raw, [other for other in rels if other != r])
    for x in set(range(size))-mask:
        assert not matches(b, raw[:x]+bytes([raw[x]^1])+raw[x+1:], rels)
    print(f'{a:#x} {name} raw={size-len(diff)}/{size} fields={len(fields)} '
          f'unmasked={size-len(mask)} unequal=0 CFI={frame["fde"]} LSDA={frame["lsda"]}')
    return b, dict(start=a, end=a+size, source_offset=offset, symbol=sym, name=name,
                   callers=callers, source_body_sha256=sha(b), target_sha=sha(raw),
                   target_hex=raw.hex(), raw_unequal=diff, relocations=rels, unwind=frame,
                   helpers=list(helpers.values()), data=data, got={d: GOT[d] for d in refs if d in GOT})


def load(folder):
    return [elf.Obj(p) for p in sorted((folder/'target/release/deps').glob('evm_json_pretty_22eb100-*.rcgu.o'))]


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('build', type=Path)
    parser.add_argument('renamed', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    target, objects, negative = elf.Target(), load(args.build), load(args.renamed)
    print('node115', elf.SHA)
    bodies, rows, seen = bytearray(), [], {}
    for address in CASES:
        body, row = inspect(target, objects, address, len(bodies))
        for h in row['helpers']:
            assert seen.setdefault(h['address'], h) == h
        other, = [f[1] for o in negative for f in o.funcs if f[0] == row['symbol']]
        assert other == body
        try:
            inspect(target, negative, address, len(bodies))
        except ValueError as exc:
            assert str(exc) == "literal mismatch at 0x93e49a: b'Reth116'"
            print('reject same code:', exc)
        else:
            raise AssertionError('accepted renamed variant')
        bodies.extend(body)
        rows.append(row)
    for d, h in sorted(seen.items()):
        print(hex(d), h['candidate_length'], h['target_length'],
              'equal outside fields' if 'raw_unequal' in h else 'extent mismatch')
    report = (json.dumps(dict(target_sha256=elf.SHA, records=rows), indent=2, sort_keys=True)+'\n').encode()
    for file, content in [('bodies.bin', bodies), ('census.json', report)]:
        if args.write:
            (HERE / file).write_bytes(content)
        assert (HERE / file).read_bytes() == content
        print(file, sha(content))
    print('PASS short, long, shifted extent, all field omissions and every unmasked byte flip')
