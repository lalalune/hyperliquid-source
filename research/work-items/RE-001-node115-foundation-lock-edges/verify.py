"""RE-001. Node #115 lock-order checks in both directions and witness insertion."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
names = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-lock-names/verify.py"))
release = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-lock-release/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

read, target = names["read"], names["target"]
ENTRY = 0x154b3b0
SITES = {
    0x154b633: "f0480fc105244bfa04", 0x154b65f: "f0480fb10df84afa04",
    0x154b92a: "ff15d83bf904", 0x154b937: "f0480fb10d2048fa04",
    0x154bc4f: "48837c240800", 0x154bc95: "488b942480000000",
    0x154bd30: "486bd670", 0x154bda7: "31c9b808000000", 0x154bdb9: "49c70700000000",
}
for collector in (0x153fc80, 0x2343b10, 0x477d230, 0x5b6f7f0):
    for pc in (collector + 117, collector + 285):
        SITES[pc] = "ff15" + struct.pack("<i", 0x64e0f20 - pc - 6).hex()
GOT = {**names["GOT"], 0x64e1070: ("14reserve_rehash", 0x155a430)}


def context(im):
    for pc, raw in SITES.items():
        require(read(im, pc, len(raw)//2).hex() == raw, f'site {pc:#x}')
    require(im.relative()[0x64e0f20] == ENTRY, "collector GOT")
    return {hex(k): v for k,v in SITES.items()}


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Offline build a', '0x154b3b0 observe 2537/2818 raw, 71 bindings', 'Eight incoming calls, three hashes, two Once methods and initial table verified.', 'Checked 17 context changes, one opcode, 71 redirects.', 'Offline build b', '0x154b3b0 observe 2537/2818 raw, 71 bindings', 'Eight incoming calls, three hashes, two Once methods and initial table verified.', 'Checked 17 context changes, one opcode, 71 redirects.', 'research/work-items/RE-001-node115-foundation-lock-order pair verified', 'research/work-items/RE-001-node115-foundation-lock-release pair verified', 'research/work-items/RE-001-node115-foundation-lock-acquire pair verified', '     Running tests/lock_tracking.rs (work/foundation-wave20-integrated/test-liner/debug/deps/lock_tracking-01ca6736ed416776)', '', 'running 9 tests', 'test identity_hash_starts_with_serial_despite_the_physical_layout ... ok', 'test constructor_captures_caller_and_assigns_distinct_identities_to_the_same_name ... ok', 'test scoped_uses_caller_locations_and_keeps_first_order_after_reversals ... ok', 'test lazy_reentry_releases_unused_payload_and_unwinding_restores_stack ... ok', 'test recursive_tracking_pushes_a_duplicate_but_skips_reverse_checks ... ok', 'test simultaneous_opposite_orders_keep_exactly_one_witness ... ok', 'test first_witness_survives_repetition_and_reversals_on_another_thread ... ok', 'test scoped_restores_the_stack_after_growth_and_recursive_unwinding ... ok', 'test stale_name_diagnostic_uses_the_missing_serial ... ok', '', 'test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 22 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.34s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.19s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.21s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.68s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    sites = context(im)
    functions, symbols = release["inputs"](directory)
    name, = [n for n in functions if "7lock_id7observe17h" in n]
    b, sec = functions[name]
    raw, linked = b.data[sec], target(im, ENTRY)
    support = {}

    def data_ref(offset):
        (label, section, ptr), = [r for p,_,_,r in b.operands(sec) if p == offset]
        owner, section, ptr = (b,section,ptr) if section else symbols[label][:3]
        require(ptr == 0, 'data symbol')
        return owner, section

    owner, table = data_ref(1485)
    for (offset,_,_,(method,_,_)), addr in zip(owner.operands(table), (0x154d100,0x1543e40), strict=True):
        require(im.relative()[0x63fdae8+offset] == addr, 'table slot')
        support[addr] = method.removeprefix('.text.')
    owner, cell = data_ref(134)
    (_,_,_,(initializer,_,_)), = owner.operands(cell)
    support[0x154d220] = initializer.removeprefix('.text.')
    hashes = [label.removeprefix('.text.') for p,_,_,(label,_,_) in b.operands(sec)
              if ENTRY+p-1 in (0x154b49e,0x154b68b,0x154ba89)]
    require(len(hashes) == 3 and len(set(hashes)) == 1, 'three hash calls')
    support[0x15c07e0] = hashes[0]
    checked = []
    for address, symbol in support.items():
        obj, body = functions[symbol]
        require(names["METHODS"][address][0] in symbol, 'support type')
        fields = [dict(offset=p,kind=k,addend=d) for p,k,d,_ in obj.operands(body)]
        code, other = obj.data[body], target(im, address)
        metrics = compare(code, other, fields)
        require(metrics["relocation_qualified"], f'support {address:#x}')
        checked.append(dict(address=hex(address), symbol=symbol, target_sha256=digest(other),
                            source_hex=code.hex(), relocations=fields, comparison=metrics))
    imports = names["lock"]["liner"]["imports"](im)
    links, fields, callees = [], [], {}
    for pos,kind,add,(label,section,ptr) in b.operands(sec):
        dest = ENTRY + pos - add + struct.unpack_from('<i', linked, pos)[0]
        link = dict(offset=pos, destination=dest, symbol=label, addend=add)
        if kind == 9 and label in ('bcmp','memcpy'):
            require(imports[dest] == label, 'import')
        elif kind == 9:
            marker, resolved = GOT[dest]
            require(marker in label and im.relative()[dest] == resolved, 'GOT target')
            link['resolved'] = resolved
            if label in functions:
                obj, body = functions[label]
                expected = target(im, resolved)
                callees[hex(resolved)] = dict(symbol=label, source_size=len(obj.data[body]),
                        size=len(expected), target_sha256=digest(expected))
        elif kind == 4 and label == '_Unwind_Resume':
            require(names['lock']['liner']['bucket']['plt_import'](im,dest) == label, 'unwind')
        elif dest == 0x15c07e0:
            require(kind == 4 and label.removeprefix('.text.') == hashes[0], 'pair hash')
        else:
            require(kind == 2 and dest in (0x64f0160,0x63fdae8,0x63fdad0), 'data destination')
            owner, section = data_ref(pos)
            link.update(names["data_binding"](im,dest,label,owner,section,0,support))
        fields.append(dict(offset=pos, kind=kind, addend=add))
        links.append(link)
    metrics = compare(raw, linked, fields)
    require(metrics["relocation_qualified"], 'order observer')
    row = dict(start=ENTRY, end=ENTRY+len(raw), method='lock pair observation', dependency=None,
               symbol=name, source_offset=0, source_body_sha256=digest(raw),
               target_body_sha256=digest(linked), relocations=fields, bindings=links, comparison=metrics)
    print(f'{ENTRY:#x} observe {metrics["raw_equal_bytes"]}/{len(raw)} raw, {len(links)} bindings')
    print('Eight incoming calls, three hashes, two Once methods and initial table verified.')
    return dict(target_sha256=SHA256, records=[row], context=sites, supporting=checked, callees=callees), raw


def check_code(row, code, target):
    result = compare(code, target, row['relocations'])
    require(result['relocation_qualified'], 'opcode')
    for field, link in zip(row['relocations'], row['bindings'], strict=True):
        pos = field['offset']
        disp, = struct.unpack_from('<i', target, pos)
        dest = row['start'] + pos - link['addend'] + disp
        require(dest == link['destination'], 'redirect')


def controls(im, records, source):
    im.blob = bytearray(im.blob)
    for address in SITES:
        p = im.offset(address)
        im.blob[p] ^= 1
        try:
            context(im)
        except ValueError as exc:
            require(str(exc) == f'site {address:#x}', 'wrong context failure')
        else:
            raise ValueError('accepted context change')
        finally:
            im.blob[p] ^= 1
    count = 0
    for row in records:
        a = row['start']
        code = source[row['source_offset']:][:row['end']-a]
        target = bytearray(read(im, a, len(code)))
        check_code(row, code, target)
        target[0] ^= 1
        require(not compare(code, target, row['relocations'])['relocation_qualified'], 'opcode')
        target[0] ^= 1
        for field in row['relocations']:
            pos = field['offset']
            target[pos] ^= 1
            require(compare(code, target, row['relocations'])['relocation_qualified'], 'displacement mask')
            try:
                check_code(row, code, target)
            except ValueError as exc:
                require(str(exc) == 'redirect', 'unexpected failure')
            else:
                raise ValueError('accepted redirect')
            target[pos] ^= 1
            count += 1
    print(f'Checked {len(SITES)} context changes, one opcode, {count} redirects.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--save', action='store_true')
    args = parser.parse_args()
    image = load_image()
    doc, data = verify(image, args.directory)
    controls(image, doc['records'], data)
    for filename, content in [('records.json', json.dumps(doc, indent=2)+'\n'), ('rebuilt.hex', data.hex()+'\n')]:
        if args.save:
            (HERE / filename).write_text(content)
        else:
            require((HERE / filename).read_text() == content, f'changed {filename}')
