"""RE-001. File and document read errors, command output and tolerance probe."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
restart = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-restart/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

target, read = restart['target'], restart['read']
inputs = restart['base']['inputs']
plt_import = restart['base']['lock']['liner']['bucket']['plt_import']
# Operation, format template, Display callback, source function.
ERRORS = {
    0x15022a0: ('read_file_to_bytes ', 0x43995a, 0x15ebba0, 'read_file_to_bytes'),
    0x1502420: ('read_file_to_string ', 0x431545, 0x15ebba0, 'read_file_to_string'),
    0x15040b0: ('read_to_string: ', 0x43aa89, 0x14fcb40, 'read_document'),
    0x1504130: ('read: ', 0x43dbe3, 0x14fcb40, 'read_document'),
}
GOT = {
    0x64df4b0: ('5Error', 0x5ca84b0),
    0x64df4c0: ('16panic_in_cleanup', 0x1680cab),
    0x64e00b8: ('9Backtrace7capture', 0x5c8afb0),
}
DIRECT = {
    0x150d950: '10format_err17',
    0x150c590: 'drop_in_place$LT$std..io..error..Error',
    0x14cc300: '9construct17',
    0x15ebba0: 'core..fmt..Display',
    0x14fcb40: '6String',
}
CALLS = {
    0x15b8c97: 0x15022a0, 0x15023e6: 0x1502420,
    0x150235f: 0x150caf0, 0x1501cbc: 0x159fca0,
    0x15011da: 0x14ccb10, 0x1563c79: 0x150caf0,
    **{pc: 0x1504130 for pc in (0x15018e1, 0x1501cf8, 0x15034a8, 0x1503812, 0x1503b82, 0x1503ef2)},
    **{pc: 0x15040b0 for pc in (0x1501920, 0x1501d2e, 0x15034de, 0x1503852, 0x1503bc2, 0x1503f32)},
}
INDIRECT = {
    0x15b8b74: (0x64e09b8, 0x5ca4d50), 0x1501cd4: (0x64e09b8, 0x5ca4d50),
    0x150233f: (0x64e09c0, 0x5ca4940), 0x1501d0e: (0x64e09c0, 0x5ca4940),
    0x1501bb0: (0x64e0950, 0x1500d20), 0x2c7da78: (0x64e1218, 0x1563bc0),
    0x1563bf0: (0x64e0958, 0x1500e50), 0x1500f1a: (0x64e0960, 0x1536720),
    **{pc: (0x64e09d8, 0x1502320) for pc in (0x15627e2, 0x1563c4d, 0x5a6a1f1)},
}


def template(name):
    return bytes([len(name)]) + name.encode() + b'\xc0\x02: \xc0\0'


SITES = {
    **{a: b'\xe8'+struct.pack('<i',d-a-5) for a,d in CALLS.items()},
    **{a: b'\xff\x15'+struct.pack('<i',slot-a-6) for a,(slot,_) in INDIRECT.items()},
    **{ptr: template(name) for name,ptr,_,_ in ERRORS.values()},
    0x4388e5: b'\xc0\x0a.tolerance\0', 0x4659e5: b'rmp', 0x4659f2: b'wc-l',
    0x446b15: b'\x0emissing file: \xc0\0', 0x442df6: b'\x1dfile_n_lines empty wc output \xc0\0',
    0x1563bf6: bytes.fromhex('4883f801750d'), 0x1563c1d: bytes.fromhex('488d35c14cedfe'),
    0x1500e71: bytes.fromhex('817c37fc2e6c7a34750e'),
    0x1500f46: bytes.fromhex('49b8003e000001000000'),
    0x150111b: bytes.fromhex('4883fe110f8383000000'),
    0x1501cb0: bytes.fromhex('488d152e3df6feb903000000'),
    0x159fdad: bytes.fromhex('458d48bf4180f91a'),
}


def context(im):
    for a, raw in SITES.items():
        require(read(im,a,len(raw)) == raw, f'site {a:#x}')
    for slot, dest in INDIRECT.values():
        require(im.relative()[slot] == dest, 'indirect target')
    for site, line, column in [(0x63fe4b0,388,11),(0x63fe4c8,391,29)]:
        require(im.location(site,im.relative()) == ('base/src/u.rs',line,column), 'probe location')
    return {hex(a):raw.hex() for a,raw in SITES.items()}


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Offline build c', '0x14ccb10 From<ParseIntError> 33/41 raw', '0x15022a0 read_file_to_bytes I/O error 90/115 raw', '0x1502420 read_file_to_string I/O error 90/115 raw', '0x15040b0 read_to_string I/O error 89/115 raw', '0x1504130 read I/O error 89/115 raw', 'Checked 45 context changes, 5 opcodes, 34 redirects.', 'Offline build d', '0x14ccb10 From<ParseIntError> 33/41 raw', '0x15022a0 read_file_to_bytes I/O error 90/115 raw', '0x1502420 read_file_to_string I/O error 90/115 raw', '0x15040b0 read_to_string I/O error 89/115 raw', '0x1504130 read I/O error 89/115 raw', 'Checked 45 context changes, 5 opcodes, 34 redirects.', 'test file_read::tests::line_count_passes_the_whole_path_and_propagates_failure ... ok', 'test file_read::tests::line_count_checks_only_the_first_field ... ok', 'test restart::tests::require_one_whole_unsigned_json_integer ... ok', 'test restart::tests::only_expand_an_initial_tilde_slash_once ... ok', 'test file_read::tests::plain_reads_and_document_dispatch ... ok', 'test restart::tests::reload_setting_and_apply_the_minimum_after_errors ... ok', 'test result: ok. 30 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.36s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.16s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    sites = context(im)
    index, symbols = inputs(directory)
    names = [n for n in index if '9file_read' in n]
    line, = [n for n in names if '10line_count17' in n]
    owner, section = index[line]
    conversion, = [label.split('_ZN6anyhow')[1] for _,kind,_,(label,_,_) in owner.operands(section)
                   if kind == 4 and 'convert..From' in label and '_ZN6anyhow' in label]
    selected = {0x14ccb10: ('_ZN6anyhow'+conversion, 'From<ParseIntError>', 'vendored-crates')}
    for a, (prefix, _, _, function) in ERRORS.items():
        candidates = []
        for name in names:
            if function not in name or 'closure' not in name:
                continue
            b,sec = index[name]
            for _,k,d,(_,s,v) in b.operands(sec):
                if k == 2 and s and b.data[s][v+d+4:].startswith(template(prefix)):
                    candidates.append(name)
        name, = candidates
        parent, = [n for n in names if function in n and 'closure' not in n]
        owner, section = index[parent]
        require(any(k == 4 and label.endswith(name) for _,k,_,(label,_,_) in owner.operands(section)),
                'parent to error callback')
        selected[a] = (name, prefix.rstrip(': ')+' I/O error', None)
    rows, rebuilt = [], bytearray()
    for a,(name,method,dep) in sorted(selected.items()):
        obj,sec = index[name]
        raw, linked = obj.data[sec],target(im,a)
        fields, links = [], []
        for p,k,d,(label,s,v) in obj.operands(sec):
            require(d == -4, 'relocation addend')
            dest = a+p-d+struct.unpack_from('<i',linked,p)[0]
            link = dict(offset=p,destination=dest,symbol=label,addend=d)
            if k == 9:
                marker,resolved = GOT[dest]
                require(marker in label and im.relative()[dest] == resolved, 'GOT')
                link['resolved'] = resolved
            elif label == '_Unwind_Resume':
                require(k == 4 and plt_import(im,dest) == label, 'unwind')
            elif dest in DIRECT:
                require(DIRECT[dest] in label, 'direct edge')
                require(k == (2 if dest in (0x15ebba0,0x14fcb40) else 4), 'edge kind')
                if k == 2:
                    require(dest == ERRORS[a][2], 'path representation')
                if dest == 0x14cc300:
                    link.update(source_size=len(obj.data[s]),target_size=len(target(im,dest)),
                                target_sha256=digest(target(im,dest)))
            else:
                require(k == 2 and dest == ERRORS[a][1], 'format pointer')
                require(obj.data[s][v:].startswith(SITES[dest]), 'format contents')
                link['literal'] = SITES[dest].hex()
            fields.append(dict(offset=p,kind=k,addend=d))
            links.append(link)
        metrics = compare(raw,linked,fields)
        require(metrics['relocation_qualified'], f'non-relocation change {a:#x}')
        rows.append(dict(start=a,end=a+len(raw),method=method,dependency=dep,symbol=name,
                         source_body_sha256=digest(raw),target_body_sha256=digest(linked),
                         source_offset=len(rebuilt),bindings=links,relocations=fields,comparison=metrics))
        rebuilt.extend(raw)
        print(f'{a:#x} {method} {metrics["raw_equal_bytes"]}/{len(raw)} raw')
    controls(im,rows,rebuilt)
    return dict(target_sha256=SHA256,records=rows,context=sites),rebuilt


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
    print(f'Checked {len(SITES)} context changes, {len(records)} opcodes, {count} redirects.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--save', action='store_true')
    args = parser.parse_args()
    image = load_image()
    doc, data = verify(image, args.directory)
    for filename, content in [('records.json', json.dumps(doc, indent=2)+'\n'), ('rebuilt.hex', data.hex()+'\n')]:
        if args.save:
            (HERE / filename).write_text(content)
        else:
            require((HERE / filename).read_text() == content, f'changed {filename}')
