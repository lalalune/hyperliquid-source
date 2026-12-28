"""RE-001. Check the Proposal JSON object arm and distinguish its two 219-byte drops."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
SOURCE = Path('research/work-items/RE-001-node115-foundation-json-signer-proposal')
seq = runpy.run_path(str(SOURCE / 'replay.py'))
c, digest = seq['census'], seq['digest']
START = 0x372d060
FIELDS = [
    0x64df508, 0x3f479f0, 0x41fa740, 0x3f48c80, 0x64e68b0, 0x3d95770,
    0x64df4a0, 0x3cba660, 0x79dce8, 0x46f3240, 0x36dc730, 0x64df4c0,
    0x3d95770, 0x64df4a0, 0x63f0a50, 0x64df4c0, 0x36cee50, 0x63f0a50, 0x64df4c0,
]
GOT = {0x64e68b0: 0x43bc8a0, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 · Proposal JSON object visitor', '', 'Foundation, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', 'Reference 3c416e953e. Does the L1TxHash and Proposal sequence model', 'also explain the object arm, including its two equal-size cleanup functions?', '', '## Evidence', '', 'ELF VA [0x372d060,0x372d3ee), FDE 0x1202fc0. The dispatcher at 0x3ca8230', 'calls the sequence arm at 0x3ca8321 and the object arm at 0x3ca8462.', 'The latter calls 0x41fa740 for the key and 0x3f48c80 for the value.', 'The call at 0x3f48d17 reaches 0x4009ad0, which loads the seven-field', 'Proposal descriptor, title and votes. The two overlapping dword loads', 'at 0x372d13a and 0x372d13e copy seven bytes of the key before the', 'value call. The row copy length at 0x372d0dd is 160. Both reader errors', 'branch to 0x372d266. Exhaustion reaches 0x372d2da and collection at', '0x372d303. The duplicate branch reaches 0x372d34d. The MessagePack', 'visitor at 0x3764c00 references L1TxHash and shares the collector', '0x3cba660 and destructor 0x3d95770.', '', '## Implementation and comparison', '', 'The MIT Rust probe in RE-001-node115-foundation-json-signer-proposal', '(ec97d88cb2) retains both consuming iterator directions for the ballot', 'map and user set, two StrRead entry paths and both signer and proposal', 'readers. It uses a derived L1TxHash wrapper over Hash32. A preliminary', '16-unit standalone wrapper model had the correct length but only', '514/834 equal outside fields. The seven-unit shared model gets both', 'the overlapping loads and the value-call displacement at +0x111.', 'This is sufficient build context. The original partition remains unknown.', '', 'Two builds yield the same object hash and 841/910 raw bytes equal,', '834/834 outside 19 PC32, PLT32 or GOTPCREL fields of four bytes with', 'addend -4. bodies.bin is the compiled body. census.json records every', 'operand, GOT binding, helper comparison and both hashes. The 68 LSDA', 'bytes agree. Check CIE and FDE bytes outside personality, CIE delta,', 'initial PC and LSDA pointer fields, with a separate personality check.', '', 'The compiled symbols distinguish pair destruction at 0x372d2b0 and', '0x372d39f from bare Proposal destruction at 0x372d377. Both targets', 'span 219 bytes and have the same ordered operand destinations, three', 'references to 0x64df4a0 followed by 0x3908d80. Each matches 203/203', 'outside fields against its own model and just 52/203 against the other.', 'All six wrong call substitutions pass masking and fail binding. The', 'checker also rejects truncation, extension, a one-byte shift and a', 'low-bit flip at every offset.', '', 'Seven helpers qualify separately. Growth is 88 versus 100 bytes.', 'Collection has equal length 562 but only 361 raw bytes in common.', 'Next isolate its ordering and sort specialization. No helper or twin', 'credit. Nested bindings, data, vtables, original type identity and', 'whole-ELF identity stay open. No gate change.', '', '## Reproduce', '', 'Run at repository root on Linux x86-64 with rustc 1.95.0 (59807616e,', 'LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and', 'binutils 2.42. The source packet pins Cargo.lock and selects offline', 'release ThinLTO, seven codegen units, overflow checks and v0 symbols.', 'Use fresh output directories. Static analysis only. Neither reader', 'nor captured program executes.', '', '```sh', 's=research/work-items/RE-001-node115-foundation-json-signer-proposal', 'p=research/work-items/RE-001-foundation-proposal-object-372d060', '(cd "$s" && sha256sum --quiet -c MANIFEST.sha256)', '(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)', 'for i in 1 2; do bash "$s/build.sh" "work/iter21/p$i"; done', 'python3 -B "$p/check.py" work/iter21/p1 work/iter21/p2 >work/iter21/preplay', 'cmp "$p/offline.log" work/iter21/preplay', 'python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify', 'python3 tools/byte_window_overlaps.py', '```', '', 'Initial generation adds --write to check.py and --register to census.py.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['f68682265f891c7fe5711ec7e272b63eaa6ecf7de915070b84990751286af9a5  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'cbb3b3854c24b998ac227ad5f81bc6831638f4986140a79764f20ef375a59123  plan.json', 'b78f1db77d5bc0c1236b95fc33fc46429d7ce3e47e6a1e1a8e260b144d5189a0  bodies.bin', '302d5f5637cb0105d46eaf35d7d0ff2e432664bb2e58c7f9e54ea3c1474bd3fb  census.json', 'eb799f080918e7e4faaf60c6769d38aa09deb9fa460af0e7eee97122cc3acdce  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def check_helper(obj, functions, target, name, sym, dest):
    if isinstance(sym['st_shndx'], int):
        helper, = [f for f in obj.funcs if f[3] == sym['st_shndx'] and f[4] == sym['st_value']]
    else:
        helper, = functions[name]
    body, actual, rel = helper[1], target.body(dest), c.rows_for(helper)
    info = dict(compiled=len(body), target=len(actual), compiled_sha256=digest(body),
                target_sha256=digest(actual))
    if len(body) == len(actual):
        metrics = c.byte_progress.compare(body, actual, rel)
        info.update(qualified=metrics['relocation_qualified'], raw=metrics['raw_equal_bytes'],
                    equal_outside_fields=metrics['equal_non_relocation_bytes'])
    print('helper', hex(dest), len(body), len(actual), info.get('qualified'), info.get('raw'))
    if dest in (0x36dc730, 0x3d95770):
        assert len(body) == len(actual) == 219 and info['qualified']
        peer = 0x36dc730 if dest == 0x3d95770 else 0x3d95770
        cross = c.byte_progress.compare(body, target.body(peer), rel)
        print('cross', hex(peer), cross['equal_non_relocation_bytes'], cross['non_relocation_bytes'])
        info['cross_equal'] = cross['equal_non_relocation_bytes']
        info['cross_qualified'] = cross['relocation_qualified']
        assert not info['cross_qualified'] and info['cross_equal'] == 52
        info['calls'] = [hex(dest+r['offset']+4+struct.unpack_from('<i', actual, r['offset'])[0])
                         for r in rel]
    return info


def compare(t, target, frame, directory):
    entries, functions, defs = [], {}, {}
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    for path in sorted(deps.glob('row_reads-*.row_reads.*.rcgu.o')):
        obj = c.Obj(path)
        for sym in obj.st.iter_symbols():
            if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                defs[sym.name] = obj, sym
        for fn in obj.funcs:
            functions.setdefault(fn[0], []).append(fn)
            if all(s in fn[0] for s in ('4Rows', 'L1TxHash', 'Proposal', 'serde_json', 'visit_map')):
                entries.append((obj, fn, digest(path.read_bytes())))
    (obj, fn, obj_hash), = entries
    symbol, = c.demangle([fn[0]])
    assert symbol.startswith('<row_reads::Rows<') and 'StrRead' in symbol
    body, code, rel = fn[1], target.body(START), c.rows_for(fn)
    assert len(body) == len(code) == frame['end'] - START == 910
    stats = c.byte_progress.compare(body, code, rel)
    assert stats['relocation_qualified'] and not c.operand_check(t, obj, fn, START)[1]
    names, helpers = [], {}
    for r, (_, kind, sym, add), dest in zip(rel, fn[2], FIELDS, strict=True):
        assert add == -4 and kind in (2, 4, 9)
        r.pop('symbol')
        if kind == 2:
            names.append(seq['check_constant'](t, defs, obj, sym, dest))
            continue
        name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
        names.append(name)
        if dest == 0x64df508:
            assert kind == 9 and name == target.imports[dest] == 'memcpy'
            continue
        if dest == 0x63f0a50:
            assert kind == 4 and name == target.plt_import(dest) == '_Unwind_Resume'
            continue
        assert (kind == 9) == (dest in GOT)
        va = GOT.get(dest, dest)
        assert va in t.fde and (kind != 9 or t.rel[dest] == va)
        if name in functions and hex(va) not in helpers:
            helpers[hex(va)] = check_helper(obj, functions, target, name, sym, va)
    names = c.demangle(names)
    for i, token in enumerate([
        'memcpy', 'has_next_key', 'Hash32', 'next_value_seed', 'grow_one', 'drop_in_place::<(',
        '_rjem_sdallocx', 'from_unique_rows', 'duplicate key', 'custom', 'drop_in_place',
        'panic_in_cleanup', 'drop_in_place::<(', '_rjem_sdallocx', '_Unwind_Resume',
        'panic_in_cleanup', 'Vec<(', '_Unwind_Resume', 'panic_in_cleanup',
    ]):
        assert token in names[i], names[i]
    assert 'MapKey' in names[2] and 'Proposal' in names[3]
    assert names[5] == names[12] and 'Proposal' in names[10] and 'L1TxHash' not in names[10]
    for va in (0x3f479f0, 0x41fa740, 0x3f48c80, 0x3d95770, 0x46f3240, 0x36dc730, 0x36cee50):
        assert helpers[hex(va)]['qualified']
    assert helpers['0x3d95770']['calls'] == helpers['0x36dc730']['calls'] == [
        '0x64df4a0', '0x64df4a0', '0x64df4a0', '0x3908d80']
    for i in (4, 5, 7, 16):
        assert 'L1TxHash' in names[i] and 'Proposal' in names[i]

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
    for i, other in [(2, 3), (3, 2), (5, 10), (10, 5), (12, 10), (16, 5)]:
        changed = bytearray(code)
        off = rel[i]['offset']
        struct.pack_into('<i', changed, off, FIELDS[other]-START-off-4)
        assert c.byte_progress.compare(body, changed, rel)['relocation_qualified']
        assert not valid(changed)
        print('rejected', hex(START+off), hex(FIELDS[other]))
    table = seq['unwind'](t, frame, obj, fn)
    print(hex(START), hex(frame['fde']), obj_hash, len(body), stats['raw_equal_bytes'],
          stats['equal_non_relocation_bytes'], len(rel), len(table)//2)
    row = dict(start=START, end=frame['end'], offset=0, component='foundation', dependency=None,
               symbol='JSON L1Map proposal object (model) ' + symbol, object_sha256=obj_hash,
               body_sha256=digest(body), target_body_sha256=digest(code), relocations=rel,
               destinations=list(map(hex, FIELDS)), got={hex(k): hex(v) for k, v in GOT.items()},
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
    for a, site, child in [(0x3ca8230, 0x3ca8462, START), (0x3f48c80, 0x3f48d17, 0x4009ad0)]:
        assert (site, 5, 'call', hex(child)) in md.disasm_lite(target.body(a), a)
        print(hex(a), hex(site), 'calls', hex(child))
    ins = {a-START: (m, op) for a, _, m, op in md.disasm_lite(target.body(START), START)}
    for offset, m, op in [
        (0x7d, 'mov', 'edx, 0xa0'), (0xb9, 'jne', '0x372d2da'),
        (0xda, 'mov', 'eax, dword ptr [r14 - 7]'), (0xde, 'mov', 'ecx, dword ptr [r14 - 4]'),
        (0xd4, 'je', '0x372d266'), (0x122, 'je', '0x372d266'),
        (0x250, 'call', '0x3d95770'), (0x2ba, 'je', '0x372d34d'),
        (0x317, 'call', '0x36dc730'), (0x33f, 'call', '0x3d95770'),
    ]:
        assert ins[offset] == (m, op)
        print(hex(START+offset), m, op)
    first, second = [compare(t, target, frame, d) for d in args.dirs]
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
