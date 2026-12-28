"""RE-001 #3929. Resolve the alternate OutcomeDeployOperation clone and permission writers."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path('research/work-items')
clone = runpy.run_path(str(ITEMS/'RE-010-i3919-exchange-vote-outcomes/census.py'))
perm = runpy.run_path(str(ITEMS/'RE-001-node115-outcome-sub-deployer-rmp/census.py'))
from byte_progress import compare
import vaults_registry_i3925 as registry

sha = perm['sha']
OP, BORROW, OWN = 0x2938c20, 0x2d1bd20, 0x2d1c2c0
NAMES = ['OutcomeDeployOperation clone for VoteGlobalAction tag 104',
         'SetSubDeployerInput MessagePack borrowed fallible buffer',
         'SetSubDeployerInput MessagePack owned Vec']
BIND = {
    0x3d4f6d0: 0x25e7670, 0x3d50270: 0x25e7940, 0x41c6110: 0x25e8750, 0x41c6610: 0x25e8bf0,
    0x3c0b9e0: 0x275bf40, 0x3c0bab0: 0x275c1f0, 0x3d52310: 0x25eab50, 0x43bd910: 0x231e050,
    0x43bd550: 0x231dc90, 0x64e4d08: 0x64e4d08, 0x7db359: 0x616a93, 0x459fa4: 0x459fa4,
    0x7db360: 0x616a9a, 0x7b375c: 0x5f572c, 0x7b3770: 0x5f5754, 0x7bab00: 0x5f6bf3,
    0x7bab2c: 0x5f6c1f, 0x7bab48: 0x5f6c3b, 0x7bab6d: 0x5f6c60, 0x7bab7a: 0x5f6c6d,
    0x7bab38: 0x5f6c2b,
}
CALLS = [(0x285c300, 0x285c426, OP), (0x2936420, 0x29366a6, OP),
         (0x2902a60, 0x2902c31, 0x226fb50),
         (0x226fb50, 0x226fc3f, BORROW), (0x226fb50, 0x226fc79, BORROW),
         (0x226fb50, 0x226fd7d, BORROW), (0x226fb50, 0x226fdab, OWN),
         (0x2272c10, 0x2272cff, OWN), (0x2272c10, 0x2272d39, OWN),
         (0x2272c10, 0x2272e3d, OWN), (0x2272c10, 0x2272e6b, OWN)]


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Outcome deployment in the alternate vote and MessagePack paths', '', 'Action-wire. Linux x86-64 node #115 SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference 669267a1a0. Static only. Three S3 residuals with empty', 'attribution. All addresses are ELF VAs with exclusive ends.', '', '## Evidence', '', 'The [earlier vote packet](../RE-010-i3919-exchange-vote-outcomes/)', 'kept the clone at 0x2938c20 as a control. Its own VoteGlobalAction', 'caller 0x2936420 subtracts 20 from the tag before indexing 0x5fdc9c.', 'Entry 84 reaches 0x293669c. The code adds 8 to the input, clones into', 'a temporary at 0x29366a6, copies 176 bytes to destination +8 and writes', '104 at +0. The checker also verifies the call at 0x285c426 and tail jump', 'at 0x293a973. All 13 clone switch entries at 0x5fe058 reproduce. Arm 12', 'at 0x2938e7f reads the count at +24. The two LEAs and add starting at', '0x2938e90 compute 22 times that count. At 0x2938ec9 the loop copies', 'bytes 0..2, 18..22 and 2..18, then advances both cursors by 22.', '', 'The [OutcomeDeployOperation serializer](../RE-010-alt-action-serializers/)', 'at 0x2902a60 calls 0x226fb50 at 0x2902c31. The latter calls the borrowed', 'row writer three times and the owned writer once. 0x2272c10 calls the', 'owned writer four times. [comparison.json](comparison.json) lists each', 'site. The borrowed keys at 0x616a93, 0x459fa4 and 0x616a9a are variant,', 'user and allowed. The owned form emits the keys inline. Both pass 20', 'address bytes through slot 0x64e4d08 to 0x2eabb50. The variant switches', 'at 0x5f572c and 0x5f5754 match the five labels of the independent', '[permission row probe](../RE-001-node115-outcome-sub-deployer-rmp/).', 'The two helpers at 0x275bf40 and 0x275c1f0 match after relocation,', 'including the +12 reference inside registerQuestionFromTemplate.', 'Both helpers already have registry entries and get no further credit.', '', '## Implementation and comparison', '', 'Reuse the MIT sources and locks of both linked probes. The nine-CGU', 'clone exposes the valid slice size bound before copying DeploymentRows.', "The original compiler's justification for eliminating an overflow", 'branch remains unknown. The 16-CGU serde row uses the same 22-byte', 'stride. The two models do not establish the exact original Rust types', 'or that every 22-byte row is valid input. Both use rustc 1.95.0,', 'ThinLTO, opt-level 3 and checked overflow.', '', '| Whole FDE | Raw equal | Outside RELA | Fields |', '| --- | ---: | ---: | ---: |', '| 0x2938c20..0x2939bb0 | 3557/3984 | 3552/3552 | 108 |', '| 0x2d1bd20..0x2d1bf62 | 522/578 | 522/522 | 14 |', '| 0x2d1c2c0..0x2d1c5d3 | 740/787 | 739/739 | 12 |', '', 'Three relocation-qualified functions, zero raw-identical and zero', 'unmatched in this set. The only fields are compiler PC32, PLT32 and', 'GOTPCREL disp32 with addend -4. The checker rebuilds twice and checks', 'each placement, including distinct callees and data in this unit.', 'The clone CIE, FDE and 212-byte exception table match after pointer', 'placement. Both row CFI programs match with no LSDA. A low-bit flip in', 'each byte, wrong lengths, clone symbol and addend changes and one', 'mutation per switch entry are rejected.', '', '## Reproduce', '', 'Run from the root with Python 3.12, Capstone 5, pyelftools 0.33 and', 'fresh directories. Only build tools and independent Rust tests run.', 'The permission test covers both boolean values, all five variants,', 'map and sequence forms, leading zeroes and six buffer capacities.', '', '```sh', 'set -eo pipefail', 'p=research/work-items/RE-001-node115-residual-outcome-actions', 'c=research/work-items/RE-010-i3919-exchange-vote-outcomes', 's=research/work-items/RE-001-node115-outcome-sub-deployer-rmp', 'bash "$c/build.sh" work/i59clonea', 'bash "$c/build.sh" work/i59cloneb', 'python3 "$c/census.py" work/i59clonea work/i59cloneb | diff -u "$c/offline.log" -', 'cargo +1.95.0 fetch --locked --manifest-path "$s/probe/Cargo.toml"', 'cargo +1.95.0 test -j2 --offline --locked --manifest-path "$s/probe/Cargo.toml" --target-dir work/i59perm/test', 'python3 "$s/census.py" work/i59perm --build', 'python3 "$p/check.py" work/i59clonea work/i59cloneb work/i59perm | diff -u "$p/offline.log" -', '(cd "$p" && sha256sum -c MANIFEST.sha256)', '```', '', 'The fetch is needed only if the locked impl-serde 0.4.0 is uncached.', 'Append `--register` to check.py and run `make catalogue` to regenerate.', '', '## Results and limitations', '', 'Only the three new placements count. Vector callees in the clone build', 'measure 549, 715 and 1,658 bytes against 500, 684 and 266. No transitive', 'helper, allocator, vtable or whole-ELF claim. No gate change. Next', "compare the alternate 456-byte priced-template clone's call bindings."]

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['41a73896d64e62ba5452eec774eab1fdea80bc0cc22f76fdadb92cd0d7ed043c  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '24889948cb9b75663eaee4cc4a275abd3d3770b73e1dfecbe218230263da2c65  comparison.json', 'dbdf55531e21855124b7f0a687acf48d51c805bfd417efd8c024157470ad457d  bodies.bin', 'b1b82dba98ff481c7b37ac7db0448046bbc70b10e2224c7403f37a439bcdb925  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def operation(left, right):
    c = clone['c']
    im = c.load_image(expected=c.TARGET)
    rows = {r['start']: r for r in c.eh_frame_records(im.blob)[1]}
    a = clone['read_build'](left)
    assert left.resolve() != right.resolve() and a == clone['read_build'](right)
    functions, jumps, locs, sizes = a
    read = lambda va, n: clone['raw'](im, va, n)
    for loc, filename in locs.values():
        assert loc == read(0x64304c0, 24) and filename == read(0x4449e9, 91)
        assert filename.endswith(b'btree/map.rs\0')
    fn = functions[clone['OP']]
    name, body, ops = fn[:3]
    assert len(body) == 3984 and clone['OTHER'] == OP
    c.FIELDS[OP] = list(clone['fields'](OP, ops))
    record = c.check(im, rows, OP, fn)
    record['source_offset'] = 0
    record['slots'] = c.slots(im)
    record['callees'] = []
    for off, (role, dest) in sorted(clone['DIRECT'][OP].items()):
        original = clone['DIRECT'][clone['OP']][off][1]
        record['callees'].append(dict(offset=off, role=role, dest=dest,
                                      target=rows[dest]['end']-dest,
                                      source=sizes.get((clone['OP'], original))))
    table = 0x5fe058
    expected = struct.pack('<13i', *(OP+o-table for o in jumps))
    assert all(0 <= o < len(body) for o in jumps) and read(table, 52) == expected
    for i in range(13):
        wrong = bytearray(expected)
        wrong[i*4] ^= 1
        assert wrong != read(table, 52)
    record['switch'] = dict(base=table, offsets=jumps, table_hex=expected.hex())
    dispatch = read(0x293642f, 35)
    arm = read(0x293669c, 45)
    assert dispatch.hex() == '488b064883e814b94d000000480f43c84889fb488d055378ccfd48630c884801c1ffe1'
    base = 0x2936449 + struct.unpack_from('<i', dispatch, 22)[0]
    assert base == 0x5fdc9c and base+struct.unpack('<i', read(base+4*(104-20), 4))[0] == 0x293669c
    assert arm.hex() == ('4883c6084989e64c89f7e875250000488d7b08bab00000004c89f6ff154b8eba03'
                         '48c70368000000e9e20e0000')
    record['vote'] = dict(table=base, dispatch_hex=dispatch.hex(), arm_hex=arm.hex())
    return record, body


def place(t, image, source, body, addr):
    target = t.read(addr, t.fde[addr]-addr)
    assert len(target) == len(body) and sha(body) == source['source_body_sha256']
    placed = bytearray(body)
    refs = source['relocations']
    links = []
    for f, link in zip(refs, source['bindings'], strict=True):
        off = f['offset']
        dest = BIND[int(link['dest'], 16)]
        assert body[off:off+4] == bytes(4)
        struct.pack_into('<i', placed, off, dest-addr-off-4)
        if 'literal' in link:
            label = link['literal'].encode()
            assert link['offset_in_literal'] == f['addend']+4
            assert t.read(dest-link['offset_in_literal'], len(label)) == label
        elif 'offsets' in link:
            assert len(link['offsets']) == 5
            for i, offset in enumerate(link['offsets']):
                assert dest+struct.unpack('<i', t.read(dest+4*i, 4))[0] == addr+offset
        elif dest == 0x64e4d08:
            assert f['kind'] == 9 and t.rela[dest] == (8, 0, 0x2eabb50)
        else:
            assert f['kind'] == 4 and dest in t.fde and target[off-1] == 232
        links.append(dict(link, dest=hex(dest), operand=target[off:off+4].hex()))
    stats = compare(body, target, refs)
    assert stats['relocation_qualified'] and placed == target
    assert placed != target[:-1] and placed != target+b'\0'
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        assert bad != placed
    frame = image.frame(addr)
    assert frame['range'] == len(target) and frame['lsda'] is None
    assert source['frame'] == dict(cie=frame['cie'].hex(), cfa=frame['cfa'].hex())
    print(hex(addr), stats['raw_equal_bytes'], 'raw', stats['non_relocation_bytes'], 'outside',
          len(refs), 'fields, placed', len(body))
    return dict(start=addr, end=t.fde[addr], symbol=source['symbol'], frame=source['frame'],
                source_body_sha256=sha(body), target_body_sha256=sha(target), relocations=refs,
                comparison=stats, bindings=links)


def check(left, right, root):
    print('node #115', perm['reader'].SHA)
    op, blob = operation(left, right)
    src, doc = perm['check'](root/'a')
    assert (src, doc) == perm['check'](root/'b')
    t = perm['reader'].Target()
    image = perm['unwind'].Image(t.b, perm['unwind'].TARGET_NAMES)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for parent, pc, dest in CALLS:
        buf = t.read(parent, t.fde[parent]-parent)
        assert (pc, 5, 'call', hex(dest)) in md.disasm_lite(buf, parent)
    parent = 0x293a800
    buf = t.read(parent, t.fde[parent]-parent)
    assert (0x293a973, 5, 'jmp', hex(OP)) in md.disasm_lite(buf, parent)
    op['tail_jump'] = [parent, 0x293a973, OP]
    arm = OP+op['switch']['offsets'][12]
    assert arm == 0x2938e7f
    assert t.read(arm+17, 11).hex() == '4b8d04bf4d8d34874d01fe'
    assert t.read(0x2938ee1, 4) == bytes.fromhex('4983c416')
    assert t.read(0x2938eea, 4) == bytes.fromhex('4883c116')
    records = [op]
    for addr, r in zip([BORROW, OWN], doc['records'], strict=True):
        off = r['source_offset']
        new = place(t, image, r, src[off:off+r['end']-r['start']], addr)
        new['source_offset'] = len(blob)+off
        records.append(new)
    helpers = []
    for original in (0x3c0b9e0, 0x3c0bab0):
        r = doc['helpers'][hex(original)]
        helpers.append(place(t, image, r, bytes.fromhex(r['source_hex']), BIND[original]))
    ledger = ITEMS/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    for r in records:
        line, = [s.split('\t') for s in ledger.read_text().splitlines() if s.startswith(hex(r['start'])+'\t')]
        assert not line[-1] and int(line[1], 16) == r['end']
    return dict(target_sha256=doc['target_sha256'], callers=CALLS, records=records,
                uncredited_variants=helpers), blob+src


def register(doc, files):
    assert HERE.parent == ITEMS
    path = str(HERE/'comparison.json')
    existing = registry.load()['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-outcome-actions-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
        windows.append(dict(id=key, component='action-wire', target='node115',
                            label=f'{NAMES[i]} ({a:#x})', start=a, end=r['end'],
                            target_body_sha256=r['target_body_sha256'],
                            source_kind='Rust 1.95.0 ThinLTO derived '+('Clone' if i == 0 else 'Serialize'),
                            boundary_basis='Whole FDE, direct callers, STT_FUNC and matching unwind',
                            source=dict(path=str(HERE/'bodies.bin'), encoding='binary',
                                        offset=r['source_offset'], length=r['end']-a,
                                        body_sha256=r['source_body_sha256']),
                            evidence=path, relocations=dict(path=path, pointer=['records', i, 'relocations'])))
    for path, data in files.items():
        path.write_bytes(data)
    registry.upsert_windows(windows, shard='research/byte-windows/fp-action-wire.json',
                            evidence={str(p): sha(b) for p, b in files.items()})


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    assert __debug__ and sys.argv[4:] in ([], ['--register'])
    doc, blob = check(*map(Path, sys.argv[1:4]))
    files = {HERE/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), HERE/'bodies.bin': blob}
    if sys.argv[4:]:
        register(doc, files)
    else:
        for path, data in files.items():
            assert path.read_bytes() == data
