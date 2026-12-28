"""Compare the three nested shell wait futures and audit the two poll destinations."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census as c, eh_frame_records, rebuild, unwind

HERE = Path(__file__).resolve().parent
START, PEER = 0x2c7fa40, 0x2a91280
GOT = {
    0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df498: 0x141e264,
    0x64e1360: 0x1681e80, 0x64e1368: 0x1681e60, 0x64df4c0: 0x1680cab,
}
TABLES = {0x1e: 0, 0x6b: 16, 0x21d: 32}
LOCATIONS = [('lu', 116, 5), ('shell', 48, 49), ('shell', 126, 52), ('lu', 111, 16)]


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 · What suspends at 0x2c7fa40?', '', 'Foundation, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', 'Reference 3fa7fb07e4. The full poll body qualifies with relocations.', "The worker's behavior and result type are unresolved. No gate requested.", '', '## Evidence', '', 'All addresses are ELF VAs. The calls at 0x2cbb490 in 0x2cb6500 and', '0x2aefef6 in 0x2aeaef0 reach the following extents, respectively.', '', '| Start | End exclusive | FDE | LSDA | Raw equal | Outside fields |', '|---|---|---|---|---|---|', '| 0x2c7fa40 | 0x2c7fd80 | 0x118e4fc | 0x270924 | 711/832 | 708/708 |', '| 0x2a91280 | 0x2a915c0 | 0x116fe70 | 0x255e40 | 713/832 | 708/708 |', '', 'The three dispatches load bytes at frame offsets 0xa0, 0x98 and 0x90.', 'The linked table entries, relative to each poll start, are below. The', 'state names are inferred from the Rust comparison and the separate', 'resumed and resumed-after-panic paths. Each target is an instruction', 'boundary and each entry agrees with the corresponding object relocation.', '', '| Frame byte | Table in first / second poll | Initial | Complete | Panicked | Pending |', '|---|---|---|---|---|---|', '| 0xa0 | 0x60afb0 / 0x603388 | +0x2b | +0x244 | +0x237 | +0x56 |', '| 0x98 | 0x60afc0 / 0x603398 | +0x78 | +0x275 | +0x261 | +0x1fe |', '| 0x90 | 0x60afd0 / 0x6033a8 | +0x22a | +0x298 | +0x289 | +0x132 |', '', 'Resume diagnostics reference base/src/shell.rs at 48:49 and 126:52', 'and base/src/lu.rs at 111:16. The spawn location is lu.rs at 116:5.', 'At +0x85 the load reads a byte at request +24. The next load reads', 'the length at +16. A zero length selects pointer 1, otherwise the poll', 'allocates and copies from the pointer at +8. The 16 bytes at 0x451330', 'spell async_wait_inner. The call at +0x126 to 0x2b3c9d0 leaves the handle', 'at frame +0x88. The pending path after calling 0x2e4adb0 at +0x144 sets', 'all three states to 3. Resumption at +0x132 reuses the handle.', '', 'On readiness the task release compares 0xcc and writes 0x84 with', 'lock cmpxchg at +0x188. Failure takes the indirect call through the', 'table at task +0x10, slot +0x20. On a nonzero result word the call', 'at +0x1b3 receives the name reference and a three-word value. The', 'inner states become 1 and the original allocation is conditionally', 'released. The Rust model interprets this as a blocking Tokio task,', 'a JoinHandle poll and a JoinError conversion. See also the static', 'paths in RE-005-node115-gate-checkers and the JoinHandle work in', 'RE-002-node115-tokio-join-handle-polls-link.', '', '## Implementation and comparison', '', 'main.rs independently models an owned request, a borrowing inner', 'future and a blocking helper taking closure then name. The String,', 'flag and Option<Box<String>> are layout hypotheses. The opaque worker', 'only retains the capture. The formatted error models the observed', 'calling convention. Neither is an implementation of the shell command.', 'The probe uses Tokio 1.53.1 and tikv-jemallocator 0.6.0 from the locked', 'RE-001-node115-foundation-spawn-wrapper crate (64667fec4e). build.sh', 'checks its manifest and uses a fresh source tree for each build.', '', 'Only the first poll is registered. The second has different tables,', 'diagnostic pointers, error conversion and both drop targets. Its full', 'comparison is under unregistered_comparison in census.json. Both', 'unlinked builds reproduce the same body, field records and helper', 'hashes. The mask is exactly 31 four-byte ELF PC32, PLT32 or GOTPCREL', 'operands. The second and third table references have addends 12 and', '28, all others -4. offline.log gives every field VA, kind, addend,', 'destination and interpretation. bodies.bin holds the compiler output.', 'The 88 LSDA bytes agree exactly for each. The replay from', 'RE-001-node115-foundation-json-time (1c51b4e4da) checks CIE and FDE', 'bytes excluding the personality, CIE link, initial PC and LSDA pointer', 'fields. Both use CIE 0x103d604 and personality slot 0x64efa28.', '', 'The two cleanup calls on unwind at +0x2f3 and +0x305 match the compiled', 'blocking and inner future drops respectively. The first pair at', '0x2c93260 and 0x2aaab40 agrees on 58/62 raw and 58/58 outside fields.', 'The second at 0x2ca6960 and 0x2ac30e0 agrees on 65/69 raw and 65/65', 'outside fields. Each references 0x64df4a0 resolving to 0x635de30.', 'No drop credit here. Prior comparisons, including the negative', 'tokio::fs::read models, are left intact.', '', 'The spawned task helper is 879 compiled versus 742 target bytes.', 'The handle poll is 362 versus 327 here. See the separate placement', 'of 0x2e4adb0 in RE-002-node115-tokio-join-handle-polls-link.', 'Our converters at 0x2c7f720 and 0x2a90e10 are 292 versus 227.', 'As an independent check, both destinations match the registered', 'archive diagnostic from 0x29b0880 on 195 bytes raw and 187/187', 'outside fields. check.py replays both RE-001-node115-exact-copy-registration', 'source slices, hashes and all ten referents per converter. No credit', 'for these earlier matches.', '', 'The spawn helper takes the table address 0x6449b00 at 0x2b3ca87.', "The probe's corresponding table has seven code relocations followed", 'by three matching offsets, trailer 96, scheduler 32 and ID 48. See', 'Tokio runtime/task/raw.rs. In particular the +0x20 call on failed', 'release maps to drop_join_handle_slow at 0x2b19230. The schedule', 'entry 0x2b2d620 matches 17/21 raw and 17/17 outside a call through', '0x64e64c8 to 0x5cee190. The other six entries differ in length.', 'Several compiled entries are five-byte jumps. The mapping gives', 'candidate roles, without proving those implementations. See', 'offline.log for all addresses and lengths.', '', 'The spawn helper, task implementations, exact source location objects', 'in the probe, final linked relocations, other unwind paths and whole', 'ELF remain open. Next test whether the multithreaded scheduler and', 'different inlining choices reproduce the 742-byte spawn helper and', 'the slow handle release.', '', '## Reproduce', '', 'From repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,', 'rustc 1.95.0 (59807616e), LLVM 22.1.2. Release ThinLTO, opt-level 3,', '16 codegen units, checked overflow, v0 symbols, saved objects, locked', 'offline dependencies, four jobs. Static reads and compilation only.', 'No program under comparison runs.', '', '```sh', 'p=research/work-items/RE-001-foundation-shell-wait-2c7fa40', 'd=$(mktemp -d work/wait.XXXXXXXX)', 'bash "$p/build.sh" "$d/a"', 'bash "$p/build.sh" "$d/b"', 'bash "$p/build.sh" "$d/reversed" --reverse', 'python3 -B "$p/check.py" "$d/a" "$d/b" "$d/reversed" >"$d/log"', 'cmp "$p/offline.log" "$d/log"', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify', 'objdump -d -Mintel --start-address=0x2c7fa40 --stop-address=0x2c7fd80 artifacts/node/115/hl-node', '```', '', 'Initial generation adds --write to check.py. Reversing the argument', 'order preserves 832 bytes but matches 681 raw and 678/708 outside', 'fields. For each poll, the verifier rejects truncation, extension,', 'a one-byte shift and a one-bit mutation at every byte. Swapping the', 'peer table, spawn location, converter or either cleanup destination', 'still passes masked comparison and fails the separate address test.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

def digest(data):
    return sha256(data).hexdigest()


def bindings(a):
    if a == START:
        table, spawn, outer, inner, block = 0x60afb0, 0x644dbe0, 0x644dc70, 0x644dc88, 0x644dbf8
        finish, drop_block, drop_inner = 0x2c7f720, 0x2c93260, 0x2ca6960
    else:
        assert a == PEER
        table, spawn, outer, inner, block = 0x603388, 0x6447158, 0x64472a0, 0x64472b8, 0x6447170
        finish, drop_block, drop_inner = 0x2a90e10, 0x2aaab40, 0x2ac30e0
    return [
        table, table+16, 0x64df480, 0x64df508, 0x451330, spawn, 0x2b3c9d0, 0x2e4adb0,
        finish, 0x64df4a0, table+32, outer, 0x64e1360, outer, 0x64e1368, 0x64df498,
        inner, 0x64e1360, inner, 0x64e1368, block, 0x64e1360, block, 0x64e1368,
        drop_block, drop_inner, 0x64df4a0, 0x63f0a50, 0x64df4c0, 0x64df4c0, 0x64df4c0,
    ]


def extract(directory):
    entries, functions, objects = [], {}, []
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    for path in sorted(deps.glob('foundation_spawn_wrapper-*.foundation_spawn_wrapper.*rcgu.o')):
        obj = c.Obj(path)
        objects.append(obj)
        for fn, name in zip(obj.funcs, c.demangle([f[0] for f in obj.funcs])):
            functions.setdefault(fn[0], []).append(fn)
            if '::poll::<foundation_spawn_wrapper::wait::' in name:
                entries.append((obj, fn, name))
    entry, = entries
    return *entry, functions, objects


def resolve(a, data, off):
    return a + off + 4 + struct.unpack_from('<i', data, off)[0]


def helper(target, functions, name, va):
    fn, = functions[name]
    src, ref, rel = fn[1], target.body(va), c.rows_for(fn)
    record = dict(compiled=len(src), target=len(ref), compiled_sha256=digest(src),
                  target_sha256=digest(ref))
    if len(src) in (62, 69):
        assert len(ref) == len(src)
        assert rel == [dict(offset=57 if len(src) == 62 else 36, type=9,
                            addend=-4, symbol='_rjem_sdallocx')]
        assert resolve(va, ref, rel[0]['offset']) == 0x64df4a0
        stats = c.byte_progress.compare(src, ref, rel)
        assert stats['relocation_qualified']
        record.update(raw=stats['raw_equal_bytes'], outside=stats['equal_non_relocation_bytes'],
                      slot='0x64df4a0')
    else:
        assert (len(src), len(ref)) in [(879, 742), (362, 327), (292, 227)]
    print('helper', hex(va), len(src), len(ref), record.get('raw'), record.get('outside'))
    return record


def diagnostics(target):
    source = Path('research/work-items/RE-001-node115-exact-copy-registration/strict.json')
    audit = json.loads(source.read_bytes())
    assert audit['target_sha256'] == c.SHA
    for va in (0x2c7f720, 0x2a90e10):
        row, = [r for r in audit['records'] if r['start'] == va]
        assert row['origin_start'] == 0x29b0880
        ref = target.body(va)
        src = row['source']
        offset = src['offset']
        code = Path(src['path']).read_bytes()[offset:offset+src['length']]
        assert digest(ref) == row['target_body_sha256'] and digest(code) == src['body_sha256']
        fields = row['relocations']
        assert len(fields) == 10 and len(code) == len(ref) == 227
        covered = set()
        for field, (i, _, old, dest) in zip(fields, row['referents'], strict=True):
            assert i == field['offset'] and field['addend'] == -4
            assert resolve(va, ref, i) == dest and resolve(0x29b0880, target.body(0x29b0880), i) == old
            covered.update(range(i, i+4))
        assert len(covered) == 40 and all(x == y or i in covered for i, (x, y) in enumerate(zip(code, ref)))
        print('archive diagnostic', hex(va), sum(x == y for x, y in zip(code, ref)), 'raw, 187/187')


def task_table(t, target, build):
    obj, fn, _, functions, objects = build
    spawn, = functions[fn[2][6][2].name]
    symbol, = [sym.name for i, k, sym, add in spawn[2] if i == 0x147 and k == 2 and add == -4]
    table, idx = next((ob, s['st_shndx']) for ob in objects
                      for s in ob.st.iter_symbols()
                      if s.name == symbol and isinstance(s['st_shndx'], int))
    base = 0x6449b00
    assert resolve(0x2b3c9d0, target.body(0x2b3c9d0), 0xba) == base
    assert len(table.bytes(idx)) == 80 and table.bytes(idx)[56:] == t.read(base+56, 24)
    assert struct.unpack('<QQQ', table.bytes(idx)[56:]) == (96, 32, 48)
    slots = [0x2b1d460, 0x2b2d620, 0x2b2d580, 0x2b15630, 0x2b19230, 0x2b17ab0, 0x2b2f8d0]
    assert sorted(table.relocs[idx]) == list(range(0, 56, 8))
    for i, va in enumerate(slots):
        kind, sym, add = table.relocs[idx][8*i]
        assert kind == 1 and add == 0 and t.rel[base+8*i] == va
        key = sym.name or table.sections[sym['st_shndx']].name.removeprefix('.text.')
        name = c.demangle([key])[0].split('::raw::')[1].split('::')[0]
        assert name == ['poll', 'schedule', 'dealloc', 'try_read_output',
                        'drop_join_handle_slow', 'drop_abort_handle', 'shutdown'][i]
        entry, = functions[key]
        ref = target.body(va)
        print('task', hex(base+i*8), hex(va), name, len(entry[1]), len(ref))
        if name == 'schedule':
            rel = c.rows_for(entry)
            assert len(ref) == len(entry[1]) == 21 and len(rel) == 1
            assert 'BlockingSchedule' in c.demangle([rel[0]['symbol']])[0]
            assert (rel[0]['offset'], rel[0]['type'], rel[0]['addend']) == (17, 9, -4)
            assert resolve(va, ref, 17) == 0x64e64c8 and t.rel[0x64e64c8] == 0x5cee190
            assert c.byte_progress.compare(entry[1], ref, rel)['relocation_qualified']


def compare(t, target, frame, build, md):
    obj, fn, name, functions, _ = build
    a = frame['start']
    code, body, rel = target.body(a), fn[1], c.rows_for(fn)
    assert len(code) == len(body) == frame['end'] - a == 832 and len(rel) == 31
    stats = c.byte_progress.compare(body, code, rel)
    assert stats['relocation_qualified'] and stats['equal_non_relocation_bytes'] == 708
    counts, bad, constants = c.operand_check(t, obj, fn, a)
    assert not bad and counts['jump-table'] == 3 and constants == [b'async_wait_inner']
    ins = {ip-a for ip, _, _, _ in md.disasm_lite(code, a)}
    dests, labels, helpers, tables = bindings(a), [], {}, {}
    for index, (dest, r, (off, kind, sym, add)) in enumerate(zip(dests, rel, fn[2], strict=True)):
        r.pop('symbol')
        assert add == TABLES.get(off, 0) - 4
        assert resolve(a, code, off) == dest
        key = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
        if off in TABLES:
            assert kind == 2
            jumps = []
            for i in range(4):
                k, section, disp = obj.relocs[sym['st_shndx']][add+4+4*i]
                assert k == 2 and section['st_shndx'] == fn[3]
                offset = dest + struct.unpack('<i', t.read(dest+4*i, 4))[0] - a
                assert offset in ins and offset == disp-4*i
                jumps.append(hex(offset))
            tables[hex(dest)] = jumps
            label = 'state table ' + str(jumps)
        elif kind == 2:
            if dest == 0x451330:
                assert t.read(dest, 16) == b'async_wait_inner'
                label = 'async_wait_inner'
            else:
                path, line, col = LOCATIONS[[dests[i] for i in (5, 11, 16, 20)].index(dest)]
                size, l, n = struct.unpack('<QII', t.read(dest+8, 16))
                assert (l, n) == (line, col)
                assert t.read(t.rel[dest], size) == f'base/src/{path}.rs'.encode()
                label = f'{path}.rs:{line}:{col}'
        elif kind == 9:
            if dest == 0x64df508:
                assert target.imports[dest] == key == 'memcpy'
            else:
                assert t.rel[dest] == GOT[dest] and GOT[dest] in t.fde
            label = c.demangle([key])[0]
        else:
            assert kind == 4
            label = c.demangle([key])[0]
            if dest == 0x63f0a50:
                assert target.plt_import(dest) == key == '_Unwind_Resume'
            else:
                assert dest in t.fde
                assert {6: 'spawn_blocking', 7: 'JoinHandle', 8: '::finish',
                        24: '::blocking<', 25: '::wait_inner::'}[index] in label
                helpers[hex(dest)] = helper(target, functions, key, dest)
        labels.append(label)
        print(hex(a+off), kind, add, hex(dest), label)
    assert sorted(h['outside'] for h in helpers.values() if 'outside' in h) == [58, 65]

    def valid(buf):
        return (len(buf) == len(code) and
                [resolve(a, buf, r['offset']) for r in rel] == dests and
                c.byte_progress.compare(body, buf, rel)['relocation_qualified'])

    assert valid(code) and not valid(code[:-1]) and not valid(code+b'\0')
    assert not valid(t.read(a+1, len(code)))
    for i in range(len(code)):
        changed = bytearray(code)
        changed[i] ^= 1
        assert not valid(changed)
    for index in (0, 5, 8, 24, 25):
        other = bindings(PEER if a == START else START)[index]
        changed = bytearray(code)
        off = rel[index]['offset']
        struct.pack_into('<i', changed, off, other-a-off-4)
        assert c.byte_progress.compare(body, changed, rel)['relocation_qualified']
        assert not valid(changed)
        print('rejected', hex(a+off), hex(other))
    lsda = unwind(t, frame, obj, fn)
    print(hex(a), hex(frame['fde']), len(code), stats['raw_equal_bytes'], 708, len(rel), len(lsda)//2)
    return dict(start=a, end=frame['end'], offset=0, component='foundation', dependency=None,
                symbol='Shell wait (model) ' + name, body_sha256=digest(body),
                target_body_sha256=digest(code), relocations=rel, destinations=list(map(hex, dests)),
                got={hex(k): hex(v) for k, v in GOT.items()}, names=labels, tables=tables,
                helper_checks=helpers, exception_table=lsda,
                **{k: frame[k] for k in ('cie', 'fde', 'lsda')}, **stats)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=3, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert len({d.resolve() for d in args.dirs}) == 3
    t, target = c.Target(), rebuild.Target()
    assert digest(t.raw) == c.SHA
    print('node115', c.SHA, 'capstone', capstone.__version__)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for caller, site, child in [(0x2cb6500, 0x2cbb490, START), (0x2aeaef0, 0x2aefef6, PEER)]:
        assert (site, 5, 'call', hex(child)) in md.disasm_lite(target.body(caller), caller)
        print(hex(caller), hex(site), 'calls', hex(child))
    cies, frames = eh_frame_records(t.raw)
    selected = {f['start']: f for f in frames if f['start'] in (START, PEER)}
    assert all(cies[f['cie']]['personality_slot'] == 0x64efa28 for f in selected.values())
    builds = [extract(d) for d in args.dirs]
    diagnostics(target)
    for build in builds[:2]:
        task_table(t, target, build)
    rows = [[compare(t, target, selected[a], build, md) for a in (START, PEER)]
            for build in builds[:2]]
    assert rows[0] == rows[1]
    row, peer = rows[0]
    assert row['destinations'] != peer['destinations'] and row['raw_equal_bytes'] == 711
    neg = builds[2][1]
    stats = c.byte_progress.compare(neg[1], target.body(START), c.rows_for(neg))
    print('reversed', digest(neg[1]), len(neg[1]), stats['raw_equal_bytes'],
          stats['equal_non_relocation_bytes'], stats['non_relocation_bytes'])
    assert not stats['relocation_qualified'] and stats['equal_non_relocation_bytes'] == 678
    doc = dict(target_sha256=c.SHA, windows_total=1, bytes_total=832, raw_equal_bytes=711,
               windows=[row], unregistered_comparison=peer)
    for file, blob in [('bodies.bin', builds[0][1][1]), ('census.json', json.dumps(doc, indent=2).encode()+b'\n')]:
        if args.write:
            (HERE/file).write_bytes(blob)
        assert (HERE/file).read_bytes() == blob
        print(file, digest(blob))
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    if readme_md_exact_mismatch((_ExactPath(__file__).resolve().parent / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    main()
