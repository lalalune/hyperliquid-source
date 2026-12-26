"""RE-001. Cache filenames, configuration and the #115 startup write boundary."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
restart = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-restart/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

base, read, target = (restart[k] for k in ('base','read','target'))
PATH, WRITE, SERIALIZE = 0x59429e0, 0x5942c00, 0x50de520
GOT = {
    **restart['GOT'],
    0x64df6a0: ('result13unwrap_failed',0x1680c30),
    0x64df4c0: ('16panic_in_cleanup',0x1680cab),
    0x64dfc18: ('ErrorImpl$GT$5debug',0x14566a0),
}
LITERALS = {
    0x9382b9: b'rmp', 0x459f60: b'json',
    0x43d024: b'\xc0\x01.\xc0\0',
    0x44f615: b'\xc0\x12/hyperliquid_data/\xc0\0',
    0x9382bc: b'called `Result::unwrap()` on an `Err` value',
}
# Offset, destination, symbol fragment and library for each table method.
TABLES = {
    0x64b66f8: [(24,0x5944f60,'vtable.shim','rust-core'),
                (32,0x5940470,'15call_once_force','rust-std')],
    0x64b67b0: [(0,0x5951260,'drop_in_place$LT$anyhow..Error','rust-core'),
                (24,0x1457040,'Debug$u20$for$u20$anyhow','vendored-crates')],
}
SITES = {
    0x4ec7244: '488d35ad695d014c8db424300100004c89f7e885b7a7004c8bbc2438010000488b942440010000488d0d06f55e01488d7c24184c89fee8b1422100',
    0x595b000: '488d3511b8b500488dbc2488000000e8cc79feff4c8bb42490000000488b942498000000488d0d4db7b500488d7c24104c89f6e8f80478ff',
    0x4ec77c6: '488d3d2b645d01488d15dc645d01488d742418e822b4a700',
    0x4e4ce9b: '488d35560d6501e8395baf00488b9c2468010000488b942470010000488d7c24404889de488d0dea0d6501e855162900',
    0x4e4d3e1: '4889442420488d3dcfaeaefb488d0dbc9366014c8d05b5086501488d542420be2b000000ff1595226901',
    0x9383c5: b'node_metadata'.hex(),
    0x918890: b'node_artifact_2'.hex(),
    **{a:value.hex() for a,value in LITERALS.items()},
}


def context(im):
    for a,h in SITES.items():
        require(read(im,a,len(h)//2).hex() == h,f'site {a:#x}')
    rel = im.relative()
    for slot,ptr in [(0x64b6818,0x9383c5),(0x649dbf8,0x918890)]:
        require(rel[slot] == ptr and read(im,slot+8,8) == struct.pack('<Q',len(SITES[ptr])//2),
                'cache key reference')
    require(im.location(0x64b6778,rel) == ('base/src/data_cache.rs',97,9) and
            im.location(0x649dcb0,rel) == ('node/src/artifact.rs',77,31), 'caller sites')
    require(digest(target(im,SERIALIZE)) ==
            '89656d925ece8e0388a453a69f79e95019c929125bf9768ed70c17ee60940771','serializer')
    return {hex(a):s for a,s in SITES.items()}


def calls(im):
    # Decode each complete caller independently of the source build.
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    section = im.named['.text']
    start = section['address']
    text = read(im,start,section['size'])
    found, i = {}, -1
    while (i := text.find(b'\xe8',i+1)) >= 0 and i+5 <= len(text):
        addr = start+i
        dest = addr+5+struct.unpack_from('<i',text,i+1)[0]
        if dest in (PATH,WRITE):
            found[addr] = dest
    require(found == {0x4e4cea2:PATH,0x4ec7256:PATH,0x5942c17:PATH,
                      0x595b00f:PATH,0x4ec77d9:WRITE}, 'path and writer calls')
    edges = {}
    for a in (0x595aff0,0x4ec71b0,0x4e4cbb0,WRITE):
        raw = target(im,a)
        for pc,size,op,arg in md.disasm_lite(raw,a):
            if op == 'call' and size == 5 and arg in map(hex,[PATH,WRITE,SERIALIZE,0x50db530]):
                edges[hex(pc)] = dict(caller=hex(a),target=arg,caller_sha256=digest(raw))
    expected = {**found,0x4ec727a:0x50db530,0x595b033:0x50db530,
                0x4e4cec6:SERIALIZE,0x5942c2f:SERIALIZE}
    require({int(k,16):int(v['target'],16) for k,v in edges.items()} == expected,'decoded calls')
    return edges


def location(im,dest,b,section):
    (p,k,d,(_,s,v)), = b.operands(section)
    _,size,line,col = struct.unpack('<QQII',b.data[section])
    file = b.data[s][v+d:v+d+size].decode()
    loc = im.location(dest,im.relative())
    require((p,k) == (0,1) and dest in (0x64b6720,0x64b6760) and
            loc == ('library/std/src/sync/once.rs',line,col) and file.endswith(loc[0]),'Once')
    return dict(location=loc,source=[file,line,col])


def verify(im,directory):
    sites, edges = context(im), calls(im)
    index, symbols = base['inputs'](directory)
    selected, probe = {}, {}
    for a,marker,method in [(PATH,'10cache_path17','data cache path'),
                             (WRITE,'11write_cache17','data cache startup write')]:
        name, = [n for n in index if n.startswith('_ZN6driver') and marker in n]
        selected[a] = name,method,None
        b,sec = index[name]
        linked = target(im,a)
        for p,k,d,(label,s,v) in b.operands(sec):
            if k != 2:
                continue
            dest = a+p+4+struct.unpack_from('<i',linked,p)[0]
            if dest in TABLES:
                obj,part,ptr = (b,s,v) if s else symbols[label][:3]
                for (off,kind,add,(sym,_,_)),(offset,addr,tag,dep) in zip(
                        obj.operands(part),TABLES[dest],strict=True):
                    require((off,kind,add,ptr) == (offset,1,0,0) and tag in sym and
                            im.relative()[dest+off] == addr, 'table binding')
                    description = {
                        0x5944f60: 'config Once shim', 0x5940470: 'config Once callback',
                        0x5951260: 'cache error drop', 0x1457040: 'cache error Debug',
                    }[addr]
                    selected[addr] = sym.removeprefix('.text.'),description,dep
            elif dest in (0x5616320,0x58621b0):
                require('Display' in label, 'formatter')
                selected[dest] = (label.removeprefix('.text.'),'cache Display',
                                  'rust-core' if dest == 0x5616320 else 'rust-alloc')
    require(len(selected) == 8, 'cache functions')
    rows, other, rebuilt = [], [], bytearray()
    for a,(symbol,method,dep) in sorted(selected.items()):
        b,sec = index[symbol]
        raw,linked = b.data[sec],target(im,a)
        fields,links = [],[]
        for p,k,d,(label,s,v) in b.operands(sec):
            require(d == -4,'relocation addend')
            dest = a+p+4+struct.unpack_from('<i',linked,p)[0]
            item = dict(offset=p,destination=dest,symbol=label,addend=d)
            if k == 9:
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
            elif k == 4 and dest == SERIALIZE:
                sym = label.removeprefix('.text.')
                require('driver5probe' in sym and a == WRITE,'probe')
                obj,part = index[sym]
                probe = dict(symbol=sym,source_hex=obj.data[part].hex(),
                             target_size=len(target(im,dest)),target_sha256=digest(target(im,dest)))
                require(len(obj.data[part]) != probe['target_size'],'unresolved serializer')
            elif dest in selected:
                require(k == (4 if dest == PATH else 2) and
                        label.removeprefix('.text.') == selected[dest][0],'callee')
            else:
                require(k == 2,'data')
                own,part,ptr = (b,s,v) if s else symbols[label][:3]
                data = own.data[part][ptr:]
                if dest in TABLES:
                    require(data == read(im,dest,len(data)) ==
                            struct.pack('<4Q',0,8,8,0) + (bytes(8) if dest == 0x64b66f8 else b''),
                            'table layout')
                    item['methods'] = [row[1] for row in TABLES[dest]]
                elif dest in LITERALS:
                    require(data.startswith(LITERALS[dest]),'literal')
                    item['literal'] = LITERALS[dest].hex()
                else:
                    item.update(location(im,dest,own,part))
            fields.append(dict(offset=p,kind=k,addend=d))
            links.append(item)
        metrics = compare(raw,linked,fields)
        require(metrics['relocation_qualified'],f'body {a:#x}')
        row = dict(start=a,end=a+len(raw),method=method,dependency=dep,symbol=symbol,
                   source_body_sha256=digest(raw),target_body_sha256=digest(linked),
                   comparison=metrics,bindings=links,relocations=fields,source_offset=len(rebuilt))
        (other if a in (0x5616320,0x1457040) else rows).append(row)
        rebuilt.extend(raw)
        print(f'{a:#x} {method} {metrics["raw_equal_bytes"]}/{len(raw)} raw.')
    require(probe and len(rows) == 6,'comparison coverage')
    print(f'{len(edges)} decoded calls. Serializer probe {len(probe["source_hex"])//2}/{probe["target_size"]} bytes.')
    controls(im,rows+other,rebuilt)
    return dict(target_sha256=SHA256,records=rows,rechecked=other,serializer_probe=probe,
                context=sites,calls=edges),rebuilt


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


EXPECTED_VALIDATION_EXACT = ['a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Capstone 5.0.7', 'Build c', '0x1457040 cache error Debug 5/9 raw.', '0x5616320 cache Display 16/19 raw.', '0x58621b0 cache Display 17/20 raw.', '0x5940470 config Once callback 93/102 raw.', '0x59429e0 data cache path 298/350 raw.', '0x5942c00 data cache startup write 156/186 raw.', '0x5944f60 config Once shim 93/102 raw.', '0x5951260 cache error drop 8/8 raw.', '9 decoded calls. Serializer probe 262/1542 bytes.', 'Checked 12 context changes, 8 opcodes, 33 redirects.', 'Success and failure each called the writer once. Both locations reached the callback and the error panicked at its caller.', 'Both node keys, state key and double extension matched under a synthetic HOME.', 'Build d', '0x1457040 cache error Debug 5/9 raw.', '0x5616320 cache Display 16/19 raw.', '0x58621b0 cache Display 17/20 raw.', '0x5940470 config Once callback 93/102 raw.', '0x59429e0 data cache path 298/350 raw.', '0x5942c00 data cache startup write 156/186 raw.', '0x5944f60 config Once shim 93/102 raw.', '0x5951260 cache error drop 8/8 raw.', '9 decoded calls. Serializer probe 262/1542 bytes.', 'Checked 12 context changes, 8 opcodes, 33 redirects.', 'Success and failure each called the writer once. Both locations reached the callback and the error panicked at its caller.', 'Both node keys, state key and double extension matched under a synthetic HOME.', 'test data_cache::tests::build_both_levels_without_normalizing ... ok', 'test data_cache::tests::only_the_complete_state_key_selects_rmp ... ok', 'test artifact_updater_enforces_strictly_increasing_index ... ok', 'test abci_stream_greeting_accept_and_reject_over_loopback ... ok', 'test evm_kvs_stream_batches_over_loopback ... ok', 'test shared_stream_msg_and_abci_latency_sampler ... ok', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test truncated_or_invalid_cache_reaches_remote_fallback ... ok', 'test signed_value_survives_pretty_cache_round_trip ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', 'test a_malformed_signed_reply_ends_the_current_poll ... ok', 'test startup_and_poll_failures_preserve_the_observed_policy ... ok', 'test retries_stop_before_index_parsing ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s']

def validation_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_EXACT else 'validation.txt'

if __name__ == '__main__':
    require(not validation_exact_mismatch((HERE / 'validation.txt').read_text().splitlines()), 'validation.txt exact mismatch')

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
