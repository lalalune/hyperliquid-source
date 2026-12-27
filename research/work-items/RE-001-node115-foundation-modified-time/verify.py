"""Node #115 whole-second file timestamp and reload selection."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
age = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-file-age/verify.py'))
err = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-time-errors/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

Build, read, code_symbol = (age[k] for k in ('Build', 'read_at', 'code_symbol'))
GOT = {**age['GOT'], **err['GOT'], 0x64dfff0: (0x1628f50, '25from_num_days_from_ce_opt'),
       0x64df830: (0x1680c10, '13unwrap_failed'), 0x64df4c0: (0x1680cab, '16panic_in_cleanup')}
CASES = {
    'io::Error': (0x14cc980, 0x14cc070, 0x63fa3a8, 0x63f8f58, 0x63f9c18, 0x451540,
                  [0x14cb850, 0x14cb640, 0x14cb900, 0x14cbc30, 0x14cbce0, 0x14cb8c0]),
    'SystemTimeError': (0x14cc830, 0x14cc640, 0x63fa288, 0x63f9678, 0x63f9df8, 0x452660,
                        [0x14cb660, 0x14cb5b0, 0x14cb940, 0x14cbb70, 0x14cbc90, 0x14cb8c0]),
    'TryFromIntError': (0x14cc9f0, 0x14cc110, 0x63fa1f8, 0x63f98d0, 0x63f9d08, 0x453a90,
                        [0x14cb740, 0x14cb610, 0x14cb920, 0x14cbae0, 0x14cbd30, 0x14cb8c0]),
}
TRAITS = {
    0x63f9678: (16,8,[0,0x14bbde0,0x5caab50,0x63f9658,0x14c5840,0x14c5aa0,0x14c5750,0x154fbc0,0x14c58a0]),
    0x63f98d0: (0,1,[0,0x14bb940,0x1686ab0,0x63f98b0,0x14c5870,0x14c5a70,0x14c5730,0x158c7b0,0x14c5890]),
    0x63f8f58: (8,8,[0x14c4d00,0x5ca5610,0x5ca84b0,0x63f8f38,0x5ca8760,0x14c5950,0x14c5750,0x5ca8730,0x14c58a0]),
    0x63f9c18: (64,8,[0x14c5540,0x14cd240,0x14cd390,0x63f9bf8,0x14cd380,0x14c5a40,0x14c5760,0x14c5780,0x14c58d0]),
    0x63f9d08: (56,8,[0x14c5370,0x14cd240,0x14cd390,0x63f9ce8,0x14cd380,0x14c5b10,0x14c5760,0x14c5780,0x14c58d0]),
    0x63f9df8: (72,8,[0x14c5590,0x14cd240,0x14cd390,0x63f9dd8,0x14cd380,0x14c5a10,0x14c5760,0x14c5780,0x14c58d0]),
}
SITES = {
    0x57d2cb0: '4c89ffff15d7dcd0004c89e74c89feff1543d3d00084c00f8458010000',
    0x57d2ce0: 'ff152addd0008b6c240883fd0175134080f501488b7c2410488b07ff10',
    0x57d2d19: '3b43600f9fc0751a8b4424043b43640f97c0750e8b04243b43680f86ec000000eb0884c00f84e2000000',
    0x57d2e84: '8b4424248943608b4424048943648b0424894368488b7b584885ff7405488b07ff10',
    0x57d2e21: '4c897b5831ed89e8',
    0x57d2ea6: '48c74358000000008b0524d3d10085c07513',
    0x4fbb70b: '48837b60000f8481000000',
    0x432625: b'\x26Error updating FileModTimeTracker for \xc0\x02: \xc0\x00'.hex(),
    0x443c67: b'\x28Last load of FileModTimeTracker failed: \xc0\x00'.hex(),
    0x15027fd: '483d00ca9a3b',
    0x1502881: 'c7430c00000000',
}


def context(im):
    for addr, expected in SITES.items():
        require(read(im, addr, len(expected)//2).hex() == expected, f'site {addr:#x}')
    for cell, function in [(0x64e0990,0x1629690), (0x64e0008,0x154ce40), (0x64e0a10,0x15027d0),
                           (0x64f01c0,0x1568de0), (0x64e0b18,0x150b310)]:
        require(im.relative()[cell] == function, 'reload binding')
    require(im.exact_fde(0x57d2c90)[1] == 0x57d2c90+748, 'poll extent')
    return {hex(k):v for k,v in SITES.items()}


def trait(im, b, sec, dest):
    size, align, slots = TRAITS[dest]
    header = struct.pack('<QQ',size,align)
    require(len(b.data[sec]) == 88 and b.data[sec][8:24] == read(im,dest+8,16) == header, 'Error header')
    offsets = [0,*range(24,88,8)]
    if not slots[0]:
        require(dest not in im.relative() and not any(b.data[sec][:8]+read(im,dest,8)), 'absent drop')
        offsets = offsets[1:]
    methods = err['slots'](im,b,sec,dest,offsets,slots[-len(offsets):])
    for pos, marker in [(24,'Debug'), (32,'Display'), (48,'source'), (56,'type_id'),
                        (64,'description'), (72,'cause'), (80,'provide')]:
        require(marker in methods[pos][1], f'trait method {pos}')
    display, _, sub = methods[40]
    require(len(b.data[sub]) == 32 and b.data[sub][8:24] == read(im,display+8,16) == header, 'Display header')
    other = err['slots'](im,b,sub,display,[0,24] if slots[0] else [24],
                         [slots[0],slots[2]] if slots[0] else [slots[2]])
    require(methods.get(0) == other.get(0) and methods[32] == other[24], 'Display methods')
    return dict(size=size,alignment=align,slots=slots)


EXPECTED_VALIDATION_TXT_EXACT = ['Rebuild a', '0x15027d0 whole-second file timestamp 233/273 raw', '0x14cc980 anyhow From io::Error 80/100 raw', '0x14cc830 anyhow From SystemTimeError 41/49 raw', '0x14cc9f0 anyhow From TryFromIntError 23/31 raw', '0x14cc070 anyhow construct io::Error 122/146 raw', '0x14cc640 anyhow construct SystemTimeError 147/170 raw', '0x14cc110 anyhow construct TryFromIntError 129/152 raw', '0x14c5540 io::Error wrapper cleanup 51/70 raw', '0x14cb640 anyhow io::Error object_ref 8/12 raw', '0x14cb900 anyhow io::Error object_boxed 7/11 raw', '0x14cbc30 anyhow io::Error object_downcast 29/33 raw', '0x14cbce0 anyhow io::Error object_drop_front 57/72 raw', '0x14cb5b0 anyhow SystemTimeError object_ref 8/12 raw', '0x14cb940 anyhow SystemTimeError object_boxed 7/11 raw', '0x14cbb70 anyhow SystemTimeError object_downcast 29/33 raw', '0x14cb740 anyhow TryFromIntError object_drop 57/72 raw', '0x14cb610 anyhow TryFromIntError object_ref 8/12 raw', '0x14cb920 anyhow TryFromIntError object_boxed 7/11 raw', '0x14cbae0 anyhow TryFromIntError object_downcast 29/33 raw', '0x14cbd30 anyhow TryFromIntError object_drop_front 57/72 raw', 'Checked 11 context changes, 22 opcodes, 71 redirects.', 'Rebuild b', '0x15027d0 whole-second file timestamp 233/273 raw', '0x14cc980 anyhow From io::Error 80/100 raw', '0x14cc830 anyhow From SystemTimeError 41/49 raw', '0x14cc9f0 anyhow From TryFromIntError 23/31 raw', '0x14cc070 anyhow construct io::Error 122/146 raw', '0x14cc640 anyhow construct SystemTimeError 147/170 raw', '0x14cc110 anyhow construct TryFromIntError 129/152 raw', '0x14c5540 io::Error wrapper cleanup 51/70 raw', '0x14cb640 anyhow io::Error object_ref 8/12 raw', '0x14cb900 anyhow io::Error object_boxed 7/11 raw', '0x14cbc30 anyhow io::Error object_downcast 29/33 raw', '0x14cbce0 anyhow io::Error object_drop_front 57/72 raw', '0x14cb5b0 anyhow SystemTimeError object_ref 8/12 raw', '0x14cb940 anyhow SystemTimeError object_boxed 7/11 raw', '0x14cbb70 anyhow SystemTimeError object_downcast 29/33 raw', '0x14cb740 anyhow TryFromIntError object_drop 57/72 raw', '0x14cb610 anyhow TryFromIntError object_ref 8/12 raw', '0x14cb920 anyhow TryFromIntError object_boxed 7/11 raw', '0x14cbae0 anyhow TryFromIntError object_downcast 29/33 raw', '0x14cbd30 anyhow TryFromIntError object_drop_front 57/72 raw', 'Checked 11 context changes, 22 opcodes, 71 redirects.', 'test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test metadata_boundaries_preserve_errors_and_discard_subseconds ... ok', 'test only_strictly_newer_representable_whole_seconds_advance ... ok', 'test polling_retries_a_failed_version_and_keeps_a_usable_value ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.29s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.62s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.07s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    sites = context(im)
    functions, builds, symbols = {}, {}, {}
    for path in sorted(directory.glob('faprobe.*.rcgu.o')):
        b = Build(path.read_bytes())
        for name,sec,_ in b.symbols:
            if sec:
                symbols[name] = b
                if name in b.functions:
                    functions.setdefault(name,[]).append((b,sec))
    root, = [s for s in functions if '13modified_time17h' in s]
    def follow(addr, name, caller=None):
        possible = functions[name]
        local = [pair for pair in possible if pair[0] is caller]
        (owner, sec), = local or possible
        if addr in builds:
            require(builds[addr][0] == name, 'inconsistent call')
        builds[addr] = name,owner,sec
    follow(0x15027d0,root)
    methods = {0x15027d0: 'whole-second file timestamp', 0x14c5540: 'io::Error wrapper cleanup'}
    direct = {0x14c5540:'drop_in_place', 0x14c4d00:'drop_in_place', 0x1553950:'LazyLock',
              0x5c84210:'12sub_timespec'}
    tables, trait_sites, types = {}, {}, {}
    for kind, (conv, ctor, vt, ref, boxed, type_id, targets) in CASES.items():
        methods[conv],methods[ctor] = f'anyhow From {kind}', f'anyhow construct {kind}'
        direct[conv],direct[ctor] = '4from17h','9construct17h'
        tables[ctor] = vt, targets
        trait_sites[targets[1]], trait_sites[targets[2]] = ref,boxed
        types[targets[3]] = type_id
        for addr,(_,marker) in zip(targets,err['VTABLE'],strict=True):
            methods[addr] = f'anyhow {kind} {marker}'
    rows, rebuilt, prior, unmatched = [], bytearray(), [], []
    work = [0x15027d0, *[v[0] for v in CASES.values()], *tables, 0x14c5540,
            *dict.fromkeys(a for _, targets in tables.values() for a in targets), 0x14c4d00, 0x1553950, 0x1628f50]
    for a in work:
        name,b,sec = builds[a]
        code, fields = b.functions[name]
        end = im.exact_fde(a)[1]
        linked = read(im,a,end-a)
        metrics = compare(code,linked,fields)
        if a == 0x14cb850:
            require(metrics['non_relocation_difference_offsets'] == [23,58], 'io drop difference')
            unmatched.append(dict(start=a,source=code.hex(),relocations=fields,comparison=metrics))
            continue
        require(metrics['relocation_qualified'], f'body {a:#x}')
        if a in (0x14cb8c0,0x14c4d00,0x1553950,0x1628f50):
            prior.append(dict(start=a,source_body_sha256=digest(code),comparison=metrics))
            continue
        links = []
        for pos,k,add,(label,sub,val) in b.operands(sec):
            require(add == -4, 'addend')
            dest = a+pos+4+struct.unpack_from('<i',linked,pos)[0]
            symbol = code_symbol(b,label,sub)
            link = dict(offset=pos,addend=add,destination=dest,symbol=symbol)
            if k == 9:
                resolved, marker = GOT[dest]
                require(marker in symbol and im.relative()[dest] == resolved, f'GOT {dest:#x}')
                link['resolved'] = resolved
                if resolved == 0x1628f50:
                    follow(resolved,symbol,b)
            elif k == 4 and dest == 0x63f0a50:
                require(err['parent']['plt_import'](im,dest) == symbol == '_Unwind_Resume','unwind')
            elif k == 4:
                require(direct[dest] in symbol, 'direct method')
                if dest != 0x5c84210:
                    follow(dest,symbol,b)
            elif k == 2 and dest == 0x64c3350:
                link['message'] = age['invalid_timestamp'](im,symbols[symbol],symbol)
            elif k == 2 and dest == 0x63fe690:
                loc = im.location(dest,im.relative())
                require(loc == ('base/src/time.rs',71,55), 'timestamp unwrap')
                (_,_,offset,(_,file_sec,p)), = b.operands(sub)
                _,size,line,col = struct.unpack('<QQII',b.data[sub])
                path = b.data[file_sec][p+offset:p+offset+size].decode()
                require(Path(path).resolve() == HERE.parents[2]/'src/node115-base/src/time/modified.rs'
                        and '.unwrap()' in Path(path).read_text().splitlines()[line-1], 'source unwrap')
                link.update(location=loc,source=[path,line,col])
            elif k == 2 and a in tables:
                vt, targets = tables[a]
                require(vt == dest and val == 0 and len(b.data[sub]) == 48, 'dispatch table')
                slots = err['slots'](im,b,sub,vt,range(0,48,8),targets)
                for (addr,method,_),(_,marker) in zip(slots.values(),err['VTABLE'],strict=True):
                    require(marker in method,'dispatch method')
                    follow(addr,method,b)
                link['methods'] = targets
            elif k == 2 and a in trait_sites:
                require(dest == trait_sites[a] and val == 0, 'trait table')
                link['table'] = trait(im,b,sub,dest)
            else:
                require(k == 2 and dest == types[a], 'TypeId address')
                raw = b.data[sub][val:val+16]
                require(raw == read(im,dest,16), 'type identity')
                link['type_id'] = raw.hex()
            links.append(link)
        require(len(fields) == len(links),'operand count')
        rows.append(dict(start=a,end=end,method=methods[a],symbol=name,
                         dependency=None if a == 0x15027d0 else ('rust-core' if a == 0x14c5540 else 'vendored-crates'),
                         source_offset=len(rebuilt),source_body_sha256=digest(code),
                         target_body_sha256=digest(linked),comparison=metrics,
                         relocations=fields,bindings=links))
        rebuilt.extend(code)
    # Two handlers are shared with the record writer's borrowed string table.
    shared = [row for row in rows if row['start'] in (0x14cb660,0x14cbc90)]
    return dict(target_sha256=SHA256,records=[row for row in rows if row not in shared],
                shared=shared,context=sites,rechecked=prior,unmatched=unmatched),rebuilt
def check_code(row, code, target):
    result = compare(code, target, row['relocations'])
    require(result['relocation_qualified'], 'opcode')
    for field, link in zip(row['relocations'], row['bindings'], strict=True):
        pos = field['offset']
        disp, = struct.unpack_from('<i', target, pos)
        dest = disp if field['kind'] == 22 else row['start'] + pos - link['addend'] + disp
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
    for record in doc['records']:
        metrics = record['comparison']
        print(f"{record['start']:#x} {record['method']} {metrics['raw_equal_bytes']}/{metrics['bytes']} raw")
    controls(image, doc['records']+doc['shared'], data)
    for filename, content in [('records.json', json.dumps(doc, indent=2)+'\n'), ('rebuilt.hex', data.hex()+'\n')]:
        if args.save:
            (HERE / filename).write_text(content)
        else:
            require((HERE / filename).read_text() == content, f'changed {filename}')
