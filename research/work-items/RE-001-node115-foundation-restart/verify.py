"""RE-001. Verify the node #115 restart setting, its callers and the home path arm."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-lock-release/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

read, target = base['read'], base['occ']['target']
GOT = {
    0x64df480: ('_rjem_malloc', 0x6355830),
    0x64df498: ('12handle_error', 0x141e264),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30),
    0x64df6e8: ('12format_inner', 0x141e3a0),
    0x64df720: ('Formatter3pad', 0x167fa70),
    0x64df830: ('option13unwrap_failed', 0x1680c10),
    0x64df9f0: ('4Once4call', 0x5c87d50),
    0x64dffd0: ('14panic_poisoned', 0x5c9d1a0),
    0x64e0918: ('13STATIC_CONFIG', 0x64f06c0),
}
TABLES = {0x63fc070: (0x150be10,0x15005d0), 0x63fe308: (0x1568710,0x155fc10)}
TEMPLATES = {
    0x43aa84: b'\xc0\x01/\xc0\0',
    0x4315ea: b'\xc0\x29/hyperliquid_data/n_restarts_to_page.json\0',
}
SITES = {
    0x2af011a: 'ff15e0109f034839c3488b5c2410722d',
    0x2cbb6b4: 'ff15465b82034839c3488b5c2410722d',
    0x1562372: '4883f8014883d000',
    0x1500c37: '6641813f7e2f74',
    0x1501b9a: 'ff15a8edfd04',
    0x1501bb0: 'ff159aedfd04',
    0x1500d3d: 'ff15edfbfd04837c241002751b',
    0x1500db2: 'ff1578fbfd04837c241002751b',
    0x1500dc9: '8b0509f4fe0485c0751a',
    0x1500dda: 'b800f00000234424483d008000000f94c0',
    0x1500ded: '488d05ccf3fe04',
    0x1501caa: '48f7d64801c6488d152e3df6feb903000000e8dfdf090084',
    0x4659e5: b'rmp'.hex(),
    0x1501d0e: 'ff15acecfd04',
    0x1501d53: 'ff1031c0',
    0x1501d8a: 'e8d12c0700',
    0x1574abc: '49bf0026000001000000',
    0x1574b5e: '488d74243031d2e8d6110000',
    0x1574b8c: '4885db0f89c8000000',
    0x1574bd8: 'ba01000000e85e110000',
    0x1574c54: '4885db0f88ae000000',
    0x1574c90: '0fb6740aff4883fe207728490fa3f77322',
    0x1574cc3: '48c744240816000000',
    **{k:v.hex() for k,v in TEMPLATES.items()},
}


def context(im):
    for address, raw in SITES.items():
        require(read(im,address,len(raw)//2).hex() == raw, f'site {address:#x}')
    for slot, address in [(0x64e1200,0x1562300), (0x64e0948,0x1500c10),
                          (0x64e0950,0x1500d20), (0x64e09c0,0x5ca4940),
                          (0x64e0930,0x5c9c810), (0x64f01c0,0x1568de0)]:
        require(im.relative()[slot] == address, 'file setting edge')
    for pc, a in [(0x2af011a,0x2aeaef0),(0x2cbb6b4,0x2cb6500)]:
        require(im.fde(pc)[0] == a, 'restart caller')
    return {hex(k):v for k,v in SITES.items()}


def location(im,dest,b,section):
    (offset,kind,add,(_,s,v)), = b.operands(section)
    require((offset,kind) == (0,1), 'file pointer')
    _,length,line,col = struct.unpack('<QQII',b.data[section])
    file = b.data[s][v+add:v+add+length].decode()
    loc = im.location(dest,im.relative())
    if dest == 0x63fe450:
        src = Path(file).resolve()
        require(src == HERE.parents[2]/'src/node115-base/src/restart.rs' and
                src.read_text().splitlines()[line-1][col-1:].startswith('load_count(')
                and loc == ('base/src/u.rs',595,5), 'setting source location')
    else:
        require(dest in (0x63fc008,0x63fe278,0x63fe330,0x63fc098) and
                loc == ('library/std/src/sync/once.rs',line,col) and file.endswith(loc[0]), 'Once site')
    return dict(location=loc,source=[file,line,col])


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Offline build c', '0x14fcb40 config path Display 16/20 raw, matched=True', '0x15005d0 config Once callback 91/102 raw, matched=True', '0x1500c10 home path expansion 219/266 raw, matched=False', '0x150be10 config Once shim 90/102 raw, matched=True', '0x155c6e0 config path Display 16/20 raw, matched=True', '0x155fc10 config Once callback 90/102 raw, matched=True', '0x1562300 restart paging threshold 165/213 raw, matched=True', '0x1568710 config Once shim 90/102 raw, matched=True', '0x15ebba0 config path Display 15/19 raw, matched=True', 'Checked 25 context changes, 8 opcodes, 27 redirects.', 'Resolved the synthetic home and checked eight successive threshold reads.', 'Offline build d', '0x14fcb40 config path Display 16/20 raw, matched=True', '0x15005d0 config Once callback 91/102 raw, matched=True', '0x1500c10 home path expansion 219/266 raw, matched=False', '0x150be10 config Once shim 90/102 raw, matched=True', '0x155c6e0 config path Display 16/20 raw, matched=True', '0x155fc10 config Once callback 90/102 raw, matched=True', '0x1562300 restart paging threshold 165/213 raw, matched=True', '0x1568710 config Once shim 90/102 raw, matched=True', '0x15ebba0 config path Display 15/19 raw, matched=True', 'Checked 25 context changes, 8 opcodes, 27 redirects.', 'Resolved the synthetic home and checked eight successive threshold reads.', 'test restart::tests::require_one_whole_unsigned_json_integer ... ok', 'test restart::tests::only_expand_an_initial_tilde_slash_once ... ok', 'test restart::tests::reload_setting_and_apply_the_minimum_after_errors ... ok', 'test result: ok. 27 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.78s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.16s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.16s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(im,directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    sites = context(im)
    index,symbols = base['inputs'](directory)
    imports = base['lock']['liner']['imports'](im)
    selected = {}
    for a, marker, name in [(0x1562300,'17restart_threshold17h','restart paging threshold'),
                            (0x1500c10,'6expand17h','home path expansion')]:
        sym, = [n for n in index if n.startswith('_ZN5paths') and marker in n]
        selected[a] = sym,name,None
        owner, sec = index[sym]
        for p,k,d,(label,s,v) in owner.operands(sec):
            if k != 2:
                continue
            dest = a+p-d+struct.unpack_from('<i',target(im,a),p)[0]
            if dest in TABLES:
                b, section, ptr = (owner,s,v) if s else symbols[label][:3]
                for i, ((off,kind,add,(method,_,_)),addr) in enumerate(zip(
                        b.operands(section),TABLES[dest],strict=True)):
                    require((off,kind,add) == (24+8*i,1,0) and ptr == 0 and
                            im.relative()[dest+off] == addr, 'Once table method')
                    require(('vtable.shim','15call_once_force')[i] in method, 'Once name')
                    selected[addr] = method.removeprefix('.text.'), ('config Once shim','config Once callback')[i], ('rust-core','rust-std')[i]
            if dest in (0x155c6e0,0x14fcb40,0x15ebba0):
                require('Display' in label, 'formatter name')
                selected[dest] = label.removeprefix('.text.'),'config path Display', 'rust-core' if dest==0x15ebba0 else 'rust-alloc'
    require(len(selected) == 9, 'selected functions')
    rows, rebuilt, negative, other = [], bytearray(), [], []
    for a, (symbol,method,dep) in sorted(selected.items()):
        b,sec = index[symbol]
        raw,linked = b.data[sec],target(im,a)
        fields, links = [], []
        for p,k,d,(label,s,v) in b.operands(sec):
            require(d == -4,'relocation addend')
            dest = a+p-d+struct.unpack_from('<i',linked,p)[0]
            item = dict(offset=p,destination=dest,symbol=label,addend=d)
            if k == 9 and label == 'memcpy':
                require(imports[dest] == label,'memcpy')
            elif k == 9:
                marker,resolved = GOT[dest]
                require(marker in label and im.relative()[dest] == resolved,'GOT')
                item['resolved'] = resolved
                if dest == 0x64e0918:
                    own,cell,ptr,size = symbols[label]
                    require((ptr,size) == (0,88) and own.data[cell] == read(im,resolved,88)
                            == bytes(80)+struct.pack('<Q',3),'static config')
                    (off,kind,add,(init,_,_)), = own.operands(cell)
                    require((off,kind,add) == (0,1,0) and 'StaticConfig4load' in init and
                            im.relative()[resolved] == 0x17785f0,'config initializer')
                    item['initializer'] = 0x17785f0
            elif k == 4 and label == '_Unwind_Resume':
                require(base['lock']['liner']['bucket']['plt_import'](im,dest) == label,'unwind')
            elif k == 4:
                require(dest == 0x1501b80 and '10load_count' in label,'setting reader')
                reader,body = index[label]
                (probe,kind,add,(predicate,_,_)), = [
                    op for op in reader.operands(body) if 'daily_liner7is_file17h' in op[3][0]]
                require((kind,add) == (9,-4) and reader.data[body][probe-2:probe] == b'\xff\x15',
                        'shared file predicate')
                owner,section = index[predicate]
                calls = [off for off,kind,add,(name,_,_) in owner.operands(section)
                         if (kind,add) == (9,-4) and name.endswith('8metadata')]
                require(len(calls) == 2, 'two metadata probes')
                check = target(im,0x1500d20)
                item.update(source_size=len(reader.data[body]), target_size=len(target(im,dest)),
                            target_sha256=digest(target(im,dest)),
                            predicate=dict(offset=probe, metadata_offsets=calls,
                                           source_size=len(owner.data[section]), target=0x1500d20,
                                           target_size=len(check), target_sha256=digest(check)))
            elif dest in selected:
                require(k == 2 and label.removeprefix('.text.') == selected[dest][0],'formatter')
            else:
                require(k == 2, 'data')
                own,section,ptr = (b,s,v) if s else symbols[label][:3]
                data = own.data[section][ptr:]
                if dest in TABLES:
                    require(data == read(im,dest,40) == struct.pack('<5Q',0,8,8,0,0),'Once table')
                    item['methods'] = TABLES[dest]
                elif dest in TEMPLATES:
                    require(data.startswith(TEMPLATES[dest]),'template')
                    item['literal'] = TEMPLATES[dest].hex()
                else:
                    item.update(location(im,dest,own,section))
            fields.append(dict(offset=p,kind=k,addend=d))
            links.append(item)
        metrics = compare(raw,linked,fields)
        row = dict(start=a,end=a+len(raw),method=method,dependency=dep,symbol=symbol,
                   source_body_sha256=digest(raw),target_body_sha256=digest(linked),
                   comparison=metrics,bindings=links,relocations=fields)
        if a == 0x1500c10:
            require(metrics['non_relocation_difference_offsets']==[111,112,115,116], 'expansion delta')
            negative.append(dict(row,source_hex=raw.hex()))
        else:
            require(metrics['relocation_qualified'], f'body {a:#x}')
            row['source_offset'] = len(rebuilt)
            (other if a in (0x155c6e0,0x15ebba0) else rows).append(row)
            rebuilt.extend(raw)
        print(f'{a:#x} {method} {metrics["raw_equal_bytes"]}/{len(raw)} raw, matched={metrics["relocation_qualified"]}')
    controls(im,rows+other,rebuilt)
    return dict(target_sha256=SHA256,records=rows,rechecked=other,negative=negative,context=sites),rebuilt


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
