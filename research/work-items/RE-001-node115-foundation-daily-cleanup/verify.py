"""RE-001. Node #115 DailyLiner release, nested cleanup and unwind."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
worker = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lock-worker/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

read, fields = worker['read'], worker['fields']
liner = worker['release']['lock']['liner']
# Daily stream -> BufWriter::drop, optional writer cleanup, registration cleanup
GROUPS = {
    0x2437900: (0x2337a10, 0x24291a0, 0x24382d0),
    0x29ed880: (0x2337a10, 0x29e1820, 0x29ef2e0),
    0x38f9130: (0x41d42a0, 0x38eb5c0, 0x38fa090),
    0x4780d00: (0x4779700, 0x4780ab0, 0x4780ea0),
    0x4783970: (0x4779700, 0x4783540, 0x4783c00),
    0x4c321d0: (0x582c410, 0x4c29cc0, 0x4c332a0),
    0x4df6090: (0x582c410, 0x4de7bb0, 0x4df8be0),
    0x51c3960: (0x582c410, 0x51aff30, 0x51c4520),
    0x57e1f80: (0x582c410, 0x57d73b0, 0x57e2b20),
    0x5a4d200: (0x582c410, 0x5a3d500, 0x5a507c0),
    0x5b1f1c0: (0x582c410, 0x5b0b790, 0x5b20840),
}
RECHECK = {0x4780d00,0x4783970,0x38eb5c0,0x38fa090,0x5b0b790,0x5b20840}
FREE, CLOSE, RESUME, PANIC, TOKEN = 0x64df4a0,0x64dfe78,0x63f0a50,0x64df4c0,0x64e10a0
SLOTS = {FREE:(0x635de30,'_rjem_sdallocx'), PANIC:(0x1680cab,'panic_in_cleanup'),
         TOKEN:(0x1570bf0,'registration..Registration$u20$as')}
CHILDREN = {0x14c3950:'5Liner6writer',0x1533e80:'Write$GT$5flush',
            0x14c4d00:'drop_in_place$LT$std..io..error..Error',
            **{buf:'bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop'
               for buf,_,_ in GROUPS.values()}}
NAMES = {360:'DailyLiner',103:'Option<BufWriter<File>>',79:'Registration'}


def body(im, a):
    return read(im,a,im.exact_fde(a)[1]-a)


def separate(im):
    # Recheck earlier, separately built helpers. In particular, the local
    # Write::flush forwards to flush_buf, while the target folded the two.
    result = {}
    for packet,addresses in [
            ('RE-001-node115-foundation-liner',[0x14c3950,0x1533e80]),
            ('RE-001-node115-foundation-registration',[0x1570bf0]),
            ('RE-002-node115-rust-vendor-wave5-census',[0x2337a10,0x41d42a0]),
            ('RE-002-node115-rust-tls-runtime-census',[0x4779700,0x582c410])]:
        directory = HERE.parent/packet
        if packet.startswith('RE-001'):
            source = bytes.fromhex((directory/'rebuilt.hex').read_text())
            data = directory/'records.json'
        else:
            source = (directory/'bodies.bin').read_bytes()
            data = directory/'census.json'
        rows = {r['start']:r for r in json.loads(data.read_text())['records']}
        for a in addresses:
            row = rows[a]
            off = row['source_offset']
            linked = body(im,a)
            raw = source[off:off+len(linked)]
            require(row['end']==a+len(linked) and digest(raw)==row['source_body_sha256'] and
                    row['target_body_sha256']==digest(linked) and
                    compare(raw,linked,row['relocations'])['relocation_qualified'],'helper')
            result[a] = dict(packet=packet,source_sha256=digest(raw))
    packet = 'RE-002-node115-wave20-alloc-drop-link'
    raw = (HERE.parent/packet/'linked-code.bin').read_bytes()[2196:2405]
    require(raw==body(im,0x14c4d00),'Error release')
    result[0x14c4d00] = dict(packet=packet,source_sha256=digest(raw))
    return result


def accumulator(im):
    packet = HERE.parent/'RE-001-node115-foundation-accumulator'
    rows = json.loads((packet/'records.json').read_text())['records']
    sources = bytes.fromhex((packet/'rebuilt.hex').read_text())
    links = {}
    for r in rows:
        a = r['start']
        for link in r['bindings']:
            dest = link['destination']
            if dest not in GROUPS:
                continue
            off = r['source_offset']
            raw = sources[off:off+r['end']-a]
            pos = link['offset']
            require('DailyLiner' in link['symbol'] and link['target_hash']==digest(body(im,dest))
                    and compare(raw,body(im,a),r['relocations'])['relocation_qualified']
                    and liner['destination'](body(im,a),a,pos)==dest,'parent release')
            links[hex(a)] = dict(offset=pos,child=hex(dest))
    require(set(links)=={'0x4c29bc0','0x4c32970','0x51c3e20','0x57d7310'},'parents')
    return links


def targets(buf,optional,registration):
    return {
        360:[0x14c3950,0x1533e80,0x14c4d00,buf,FREE,CLOSE,FREE,FREE,TOKEN,FREE,
             FREE,CLOSE,FREE,RESUME,optional,FREE,FREE,registration,RESUME,PANIC,PANIC],
        103:[buf,FREE,CLOSE,FREE,CLOSE,RESUME],
        79:[TOKEN,FREE,FREE,RESUME],
    }


EXPECTED_MAIN_EXACT = ['#![allow(dead_code)]', 'use node115_base::{build_mode, registration, time};', '#[path = "../../../src/node115-base/src/cadence.rs"]', 'mod cadence;', '#[path = "../../../src/node115-base/src/daily_liner.rs"]', 'mod daily_liner;', 'mod liner;', '#[path = "../../../src/node115-base/src/liner_date.rs"]', 'mod liner_date;', '#[path = "../../../src/node115-base/src/record_writer.rs"]', 'mod record_writer;', 'use std::{', '    fs::File,', '    hint::black_box,', '    io::{BufWriter, Error, Write},', '    ptr::drop_in_place,', '};', '#[global_allocator]', 'static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', 'fn main() {', '    black_box(drop_in_place::<daily_liner::DailyLiner> as *const ());', '    black_box(drop_in_place::<registration::Registration> as *const ());', '    black_box(drop_in_place::<Option<BufWriter<File>>> as *const ());', '    black_box(drop_in_place::<Error> as *const ());', '    black_box(liner::Liner::writer as *const ());', '    black_box(BufWriter::<File>::flush as *const ());', '}']

def main_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_MAIN_EXACT else 'main.rs'

EXPECTED_VALIDATION_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Offline comparison c', '11 daily releases, 4 accumulator edges', 'Rejected 99 code mutations and 341 operand changes.', "New {'bytes': 4878, 'raw_equal_bytes': 3854, 'relocation_bytes': 1116, 'non_relocation_bytes': 3762, 'equal_non_relocation_bytes': 3762, 'windows': 27, 'raw_equal_windows': 0, 'relocation_qualified_windows': 27}", "Rechecked {'bytes': 1084, 'raw_equal_bytes': 851, 'relocation_bytes': 248, 'non_relocation_bytes': 836, 'equal_non_relocation_bytes': 836, 'windows': 6, 'raw_equal_windows': 0, 'relocation_qualified_windows': 6}", "Local helper lengths and separate matched target lengths [('0x14c3950', 314, 354), ('0x1533e80', 5, 346), ('0x1570bf0', 343, 347), ('0x2337a10', 31, 482), ('0x41d42a0', 31, 482), ('0x4779700', 31, 442), ('0x582c410', 31, 442), ('0x14c4d00', 168, 209)]", 'Offline comparison d', '11 daily releases, 4 accumulator edges', 'Rejected 99 code mutations and 341 operand changes.', "New {'bytes': 4878, 'raw_equal_bytes': 3854, 'relocation_bytes': 1116, 'non_relocation_bytes': 3762, 'equal_non_relocation_bytes': 3762, 'windows': 27, 'raw_equal_windows': 0, 'relocation_qualified_windows': 27}", "Rechecked {'bytes': 1084, 'raw_equal_bytes': 851, 'relocation_bytes': 248, 'non_relocation_bytes': 836, 'equal_non_relocation_bytes': 836, 'windows': 6, 'raw_equal_windows': 0, 'relocation_qualified_windows': 6}", "Local helper lengths and separate matched target lengths [('0x14c3950', 314, 354), ('0x1533e80', 5, 346), ('0x1570bf0', 343, 347), ('0x2337a10', 31, 482), ('0x41d42a0', 31, 482), ('0x4779700', 31, 442), ('0x582c410', 31, 442), ('0x14c4d00', 168, 209)]", 'node115-base tests', 'test an_unused_stream_opens_when_replaced_or_dropped ... ok', 'test failed_final_flush_releases_the_directory_registration ... ok', 'test failed_release_installs_the_new_writer_before_unwinding ... ok', '166 passed 0 failed', 'node115-base feature', 'test an_unused_stream_opens_when_replaced_or_dropped ... ok', 'test failed_release_installs_the_new_writer_before_unwinding ... ok', 'test failed_final_flush_releases_the_directory_registration ... ok', '184 passed 0 failed']

def validation_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_EXACT else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if main_exact_mismatch(open(_exact_dir / 'main.rs').read().splitlines()):
        raise AssertionError('main.rs exact mismatch')
    if validation_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    src = (HERE.parents[2]/'src/node115-base/src/liner.rs').read_text()
    flush = '    pub(crate) fn flush'
    require(src.count(flush)==1 and (directory/'liner.rs').read_text()==
            src.replace(flush,'    #[inline(always)]\n'+flush),'flush input')
    index,_ = worker['release']['inputs'](directory)
    selected = {}
    for n,marker in [(360,'daily_liner..DailyLiner'),(103,'Option$LT$std..io..buffered..bufwriter'),
                     (79,'registration..Registration')]:
        name, = [key for key in index if 'drop_in_place' in key and marker in key]
        obj,section = index[name]
        require(len(obj.data[section])==n,'source extent')
        selected[n] = name
    b,s = index[selected[360]]
    matches = {a for a,end in im.fde_ends.items() if end-a==360 and
               compare(b.data[s],body(im,a),fields(b,s))['relocation_qualified']}
    require(matches==GROUPS.keys(),'full extent search')
    require(liner['imports'](im)[CLOSE]=='close' and
            liner['bucket']['plt_import'](im,RESUME)=='_Unwind_Resume','imports')
    helpers = separate(im)
    parents = accumulator(im)
    records, rechecked = [],[]
    code = bytearray()
    redirects = mutations = 0
    for root,group in GROUPS.items():
        buf,optional,registration = group
        expected = targets(*group)
        for n,a in [(360,root),(103,optional),(79,registration)]:
            name = selected[n]
            b,s = index[name]
            raw = b.data[s]
            linked = body(im,a)
            masks = fields(b,s)
            metrics = compare(raw,linked,masks)
            require(metrics['relocation_qualified'],'drop body')
            links = []
            for (pos,k,add,(label,_,_)),dest in zip(b.operands(s),expected[n],strict=True):
                require(add==-4 and k==(9 if dest in SLOTS or dest==CLOSE else 4) and
                        liner['destination'](linked,a,pos)==dest,'release operand')
                symbol = label.removeprefix('.text.')
                link = dict(offset=pos,destination=dest,symbol=symbol)
                if dest in SLOTS:
                    function,marker = SLOTS[dest]
                    require(im.relative()[dest]==function and marker in symbol,'slot')
                    link['function'] = function
                elif dest in CHILDREN:
                    require(CHILDREN[dest] in symbol,'direct child')
                    function = dest
                else:
                    require(symbol=={CLOSE:'close',RESUME:'_Unwind_Resume',
                                     optional:selected[103],registration:selected[79]}[dest],
                            'child or import')
                    function = None
                if function in helpers:
                    owner,sec = index[symbol]
                    current = owner.data[sec]
                    item = helpers[function]
                    info = dict(symbol=symbol,local_hex=current.hex(),relocations=fields(owner,sec),
                                target_size=len(body(im,function)),target_hash=digest(body(im,function)))
                    require(item.setdefault('local',info)==info,'consistent local helper')
                changed = bytearray(linked)
                changed[pos] ^= 1
                require(liner['destination'](changed,a,pos)!=dest,'redirect')
                redirects += 1
                links.append(link)
            for pos in {360:[0x10,0x46,0x9d,0x11b,0x14e],103:[9,0x12],79:[6,0x14]}[n]:
                changed = bytearray(linked)
                changed[pos] ^= 1
                require(not compare(raw,changed,masks)['relocation_qualified'],'mutation')
                mutations += 1
            row = dict(start=a,end=a+n,method='drop_in_place '+NAMES[n],dependency='rust-core',
                       symbol=name,source_body_sha256=digest(raw),target_body_sha256=digest(linked),
                       relocations=masks,bindings=links,comparison=metrics)
            if a in RECHECK:
                row['source_hex'] = raw.hex()
                rechecked.append(row)
            else:
                row['source_offset'] = len(code)
                code.extend(raw)
                records.append(row)
    print(len(matches),'daily releases,',len(parents),'accumulator edges')
    print('Rejected',mutations,'code mutations and',redirects,'operand changes.')
    print('New',summarize([r['comparison'] for r in records]))
    print('Rechecked',summarize([r['comparison'] for r in rechecked]))
    print('Local helper lengths and separate matched target lengths',
          [(hex(a),len(v['local']['local_hex'])//2,v['local']['target_size']) for a,v in helpers.items()])
    return dict(target_sha256=SHA256,records=records,rechecked=rechecked,
                parents=parents,helpers={hex(a):v for a,v in helpers.items()}),code

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    doc,code = verify(load_image(),args.directory)
    for filename,content in [('records.json',json.dumps(doc,indent=2)+'\n'),('rebuilt.hex',code.hex()+'\n')]:
        path = HERE/filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content,f'changed {filename}')
