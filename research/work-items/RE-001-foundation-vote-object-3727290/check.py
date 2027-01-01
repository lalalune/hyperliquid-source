"""RE-001. Verify the object arm of the validator action L1Map reader."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / 'RE-001-node115-foundation-json-validator-action-rows'
seq = runpy.run_path(str(SOURCE / 'replay.py'))
c, digest = seq['census'], seq['digest']
START = 0x3727290
KEY = 'ValidatorL1VoteAction'
VALUE = 'ActionTracker'
FIELDS = [
    0x64df508, 0x3f479f0, 0x4730180, 0x3f49d00, 0x64e6888,
    0x3cb9810, 0x36dfda0, 0x3da4490, 0x64df4a0, 0x79dce8,
    0x46f3240, 0x64df4a0, 0x63f0a50, 0x36d05d0, 0x64df4c0,
    0x36dfda0, 0x64df4c0, 0x36d25d0, 0x63f0a50, 0x64df4c0,
]
GOT = {0x64e6888: 0x43bd0f0, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 · Validator action JSON object visitor', '', 'Foundation, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', 'Reference 3c416e953e. Can the independently authored Rust model used', 'for the sequence visitor also explain the complete object arm and', 'distinguish its error cleanup paths?', '', '## Evidence', '', 'ELF VA [0x3727290,0x37275b6), FDE 0x1202694. The parent at 0x402d190', 'references ValidatorL1VoteTracker and calls 0x3c787b0 twice. That', 'dispatcher calls the object visitor at 0x3c789e2. The visitor calls', '0x4730180 for the key and 0x3f49d00 for the value. The former leads to', 'the D Q C P G O E tag table, checked against the seven compiled', 'referents. The latter calls 0x4050b60, which references ActionTracker.', 'The row stride at 0x3727300 is 304 bytes. Collection at 0x3727491', 'shares 0x3cb9810 with the sequence arm.', '', 'The key error branch at 0x3727363 goes to vector cleanup. The value', 'error at 0x37273a5 first reaches a call to 0x36dfda0 at 0x37274cb.', 'The compiled symbol identifies the latter as key destruction. The', 'unwind paths also distinguish dropping the pair (0x36d05d0), the key', '(0x36dfda0), and the vector (0x36d25d0). The duplicate branch at', '0x37274a5 reaches the 13-byte duplicate key string at 0x79dce8.', '', '## Implementation and comparison', '', 'Reuse the MIT ordered vote declarations and Rows::visit_map in', 'RE-001-node115-foundation-json-validator-action-rows from ba4422d388.', 'The earlier packet registered the sequence arm at 0x37716b0.', 'The reader also instantiates the global vote type. An exploratory', 'wrapper ordering only by tag and retaining a separate vote iterator', 'produced 893 bytes with 16 units. Several inputs changed together,', 'so this miss does not isolate ordering or codegen as the cause.', '', 'Two clean builds give identical object SHA-256, 732/806 raw bytes', 'equal and 726/726 equal outside 20 four-byte PC32, PLT32 or GOTPCREL', 'operands with addend -4. bodies.bin contains the unlinked compiler', 'output. census.json records each operand, name, destination, GOT', 'resolution and separate comparisons for ten helpers. All ten qualify', 'after their own relocation exclusions. The checker rejects a one-byte', 'shift, truncation, extension, a low-bit flip at each offset and five', 'incorrect call destinations that survive masking. The 92 LSDA bytes', 'match. CIE and FDE checks exclude the personality, CIE delta, initial', 'PC and LSDA pointer fields and validate the personality slot separately.', '', 'The key and value roles are inferred from the compiled instances and', 'xrefs. Original type identities, nested relocation bindings, data,', 'vtables and whole-program identity remain open. No credit for helpers,', "twins or gates. Next check the value reader's internal bindings against", 'the derived struct instance.', '', '## Reproduce', '', 'Run from the repository root on Linux x86-64 in fresh build directories.', 'rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7,', 'pyelftools 0.33, GNU binutils 2.42. The source packet pins Cargo.lock,', 'offline release ThinLTO, 16 codegen units, overflow checks and v0', 'mangling. Static only. No captured program or generated reader runs.', '', '```sh', 's=research/work-items/RE-001-node115-foundation-json-validator-action-rows', 'p=research/work-items/RE-001-foundation-vote-object-3727290', '(cd "$s" && sha256sum --quiet -c MANIFEST.sha256)', '(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)', 'for i in 1 2; do bash "$s/build.sh" "work/iter21/clean$i"; done', 'python3 -B "$p/check.py" work/iter21/clean1 work/iter21/clean2 >work/iter21/runlog', 'cmp "$p/offline.log" work/iter21/runlog', 'python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify', 'python3 tools/byte_window_overlaps.py', '```', '', 'Initial capture adds --write to check.py and --register to census.py.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['c287b28750ecb0565c4763208015b6108c4c3adfd189378d5fae876a0c97e6a5  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'e5e6f57e5a8df11f12e31f9dc26bc8aa9597e959ed67c36ee795fbf8b03fd9d1  plan.json', '05c4f22c5f9cf048ef1968e6effae443f9d636f925071121f98f4c42256378c7  bodies.bin', '162274815d5d6ceb5fc445dd0750bd3b5aaaabd8f2aebc3a58a8dc9ab738a27d  census.json', 'af176e6c28d203359fdd4f9bae10cf7b36faeb387ab497d7b87a658afa6db95e  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def check_body(t, target, frame, directory):
    entries, funcs, tables, defs = [], {}, [], {}
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    for path in sorted(deps.glob('row_reads-*.row_reads.*.rcgu.o')):
        obj = c.Obj(path)
        tables.extend(seq['tags'](t, obj))
        for sym in obj.st.iter_symbols():
            if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                defs[sym.name] = obj, sym
        for fn in obj.funcs:
            funcs.setdefault(fn[0], []).append(fn)
            if all(s in fn[0] for s in ('4Rows', KEY, VALUE, 'serde_json', 'visit_map')):
                entries.append((obj, fn, digest(path.read_bytes())))
    assert tables == ['DQCPGOE']
    (obj, fn, obj_hash), = entries
    symbol, = c.demangle([fn[0]])
    assert symbol.startswith('<row_reads::Rows<') and 'StrRead' in symbol
    body, code, rel = fn[1], target.body(START), c.rows_for(fn)
    assert len(body) == len(code) == frame['end'] - START == 806
    stats = c.byte_progress.compare(body, code, rel)
    assert stats['relocation_qualified'] and not c.operand_check(t, obj, fn, START)[1]
    names, helpers = [], {}
    for r, (_, k, sym, add), dest in zip(rel, fn[2], FIELDS, strict=True):
        assert add == -4 and k in (2, 4, 9)
        r.pop('symbol')
        if k == 2:
            names.append(seq['check_constant'](t, defs, obj, sym, dest))
            continue
        name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
        names.append(name)
        if dest == 0x64df508:
            assert k == 9 and name == target.imports[dest] == 'memcpy'
            continue
        if dest == 0x63f0a50:
            assert k == 4 and name == target.plt_import(dest) == '_Unwind_Resume'
            continue
        assert (k == 9) == (dest in GOT)
        va = GOT.get(dest, dest)
        assert va in t.fde and (k != 9 or t.rel[dest] == va)
        if name in funcs and hex(va) not in helpers:
            if isinstance(sym['st_shndx'], int):
                helper, = [x for x in obj.funcs if x[3] == sym['st_shndx'] and x[4] == sym['st_value']]
            else:
                helper, = funcs[name]
            src, actual = helper[1], target.body(va)
            info = dict(compiled=len(src), target=len(actual), compiled_sha256=digest(src),
                        target_sha256=digest(actual))
            if len(src) == len(actual):
                metrics = c.byte_progress.compare(src, actual, c.rows_for(helper))
                info.update(qualified=metrics['relocation_qualified'], raw=metrics['raw_equal_bytes'])
            helpers[hex(va)] = info
            print('helper', hex(va), len(src), len(actual), info.get('qualified'), info.get('raw'))
    names = c.demangle(names)
    for i, words in enumerate([
        ('memcpy',), ('has_next_key',), ('deserialize_enum', KEY), ('next_value_seed', VALUE),
        ('grow_one', KEY, VALUE), ('from_unique_rows', KEY, VALUE), ('drop_in_place', KEY),
        ('Drop>::drop', KEY, VALUE), ('_rjem_sdallocx',), ('duplicate key',), ('custom',),
        ('_rjem_sdallocx',), ('_Unwind_Resume',), ('drop_in_place::<(', KEY, VALUE),
        ('panic_in_cleanup',), ('drop_in_place', KEY), ('panic_in_cleanup',),
        ('drop_in_place', 'Vec<(', KEY, VALUE), ('_Unwind_Resume',), ('panic_in_cleanup',),
    ]):
        assert all(word in names[i] for word in words), names[i]
    assert names[6] == names[15] and VALUE not in names[6]
    for va in (0x3f479f0, 0x4730180, 0x3f49d00, 0x36dfda0, 0x43bd0f0, 0x3da4490, 0x3cb9810, 0x46f3240, 0x36d05d0, 0x36d25d0):
        assert helpers[hex(va)]['qualified']

    def valid(buf):
        if len(buf) != len(body):
            return False
        addresses = [START+r['offset']+4+struct.unpack_from('<i', buf, r['offset'])[0] for r in rel]
        return addresses == FIELDS and c.byte_progress.compare(body, buf, rel)['relocation_qualified']

    assert valid(code) and not valid(code[:-1]) and not valid(code+b'\0')
    assert not valid(t.read(START+1, len(code)))
    for i in range(len(code)):
        changed = bytearray(code)
        changed[i] ^= 1
        assert not valid(changed)
    for i, other in [(2, 3), (3, 2), (6, 13), (7, 17), (15, 17)]:
        changed = bytearray(code)
        off = rel[i]['offset']
        struct.pack_into('<i', changed, off, FIELDS[other]-START-off-4)
        assert c.byte_progress.compare(body, changed, rel)['relocation_qualified']
        assert not valid(changed)
        print('rejected', hex(START+off), hex(FIELDS[other]))
    table = seq['unwind'](t, frame, obj, fn)
    print(hex(START), hex(frame['fde']), obj_hash, len(body), stats['raw_equal_bytes'],
          stats['equal_non_relocation_bytes'], len(rel), len(table)//2, tables[0])
    row = dict(start=START, end=frame['end'], offset=0, component='foundation', dependency=None,
               symbol='JSON L1Map validator action object (model) ' + symbol, object_sha256=obj_hash,
               body_sha256=digest(body), target_body_sha256=digest(code), relocations=rel,
               destinations=list(map(hex, FIELDS)), got={hex(k):hex(v) for k,v in GOT.items()},
               names=names, helper_checks=helpers, exception_table=table,
               **{k: frame[k] for k in ('cie', 'fde', 'lsda')}, **stats)
    doc = dict(target_sha256=c.SHA, windows_total=1, bytes_total=len(body),
               raw_equal_bytes=stats['raw_equal_bytes'], windows=[row])
    return body, json.dumps(doc, indent=2).encode() + b'\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t, target = c.Target(), seq['rebuild'].Target()
    assert digest(t.raw) == c.SHA
    print('node115', c.SHA, 'capstone', capstone.__version__)
    seq['edges'](t, target)
    cies, frames = seq['eh_frame_records'](t.raw)
    frame, = [f for f in frames if f['start'] == START]
    assert cies[frame['cie']]['personality_slot'] == 0x64efa28
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = {a: (m, op) for a, _, m, op in md.disasm_lite(target.body(START), START)}
    for a, m, op in [
        (0x3727300, 'imul', 'rdi, r14, 0x130'), (0x3727341, 'jne', '0x372746a'),
        (0x3727363, 'je', '0x37274d0'), (0x37273a5, 'je', '0x37274be'),
        (0x37274cb, 'call', '0x36dfda0'), (0x37274a5, 'je', '0x3727522'),
        (0x3727576, 'call', '0x36d05d0'), (0x372758e, 'call', '0x36dfda0'),
        (0x37275a3, 'call', '0x36d25d0'),
    ]:
        assert ins[a] == (m, op)
        print(hex(a), m, op)
    first, second = [check_body(t, target, frame, d) for d in args.dirs]
    assert first == second
    for name, blob in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/name).write_bytes(blob)
        assert (HERE/name).read_bytes() == blob
        print(name, digest(blob))
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    main()
