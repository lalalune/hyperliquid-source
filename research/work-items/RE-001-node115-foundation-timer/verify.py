"""Node #115 Foundation split timer poll and scheduler release paths."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
scheduled = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-scheduled/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

cal, read, symbol = (scheduled[k] for k in ('cal','read','symbol'))
KINDS = {
    'outer': ('9scheduled4wait28', 273, 'zero bypass and timer poll'),
    'inner': ('9scheduled10timer_wait28', 772, 'duration and sleep poll'),
    'wait': ('scheduled..timer_wait$', 114, 'timer wait release'),
    'sleep': ('46drop_in_place$LT$tokio..time..sleep..Sleep', 96, 'Sleep release'),
    'timer': ('70drop_in_place$LT$core..option..Option$LT$tokio..runtime..Timer', 136, 'timer entry release'),
    'handle': ('54drop_in_place$LT$tokio..runtime..scheduler..Handle', 43, 'scheduler handle release'),
}
GOT = {
    **scheduled['GOT'],
    0x64e1368: (0x1681e60, 'panic_const_async_fn_resumed'),
    0x64dfe40: (0x5ceafd0, 'TimerEntry$GT$4drop'),
}
OUTER = {
    0x2d4f790: (0x6105f4, 0x2d4f8b0, 0x2dfec10, 0x6451428, 0x2e00f30),
    0x5a2f550: (0x938f54, 0x5a2f760, 0x5a52490, 0x64b8130, 0x5a55e70),
}
CALLERS = {0x2cf09c7: 0x2cf08b0, 0x2e072c6: 0x2e071c0, 0x2e076f0: 0x2e075f0, 0x2e3fd8f: 0x2e3ed10}


def inputs(directory):
    module = HERE.parents[2]/'src/node115-base/src/scheduled.rs'
    require((directory/'scheduled.rs').read_text() == module.read_text().replace('//!', '//')
            and (directory/'driver.rs').read_bytes() == (HERE/'driver.rs').read_bytes(), 'input source')
    index = scheduled['objects'](directory)
    names = {}
    for kind, (part, size, _) in KINDS.items():
        names[kind], = [name for name, (obj, sec) in index.items()
                        if part in name and len(obj.data[sec]) == size]
    return index, names


def match(im, index, names):
    found = {}
    for kind, name in names.items():
        obj, _ = index[name]
        source, fields = obj.functions[name]
        candidates = set()
        for a, end in im.fde_ends.items():
            if end-a == len(source) and compare(source, read(im,a,len(source)), fields)['relocation_qualified']:
                candidates.add(a)
        found[kind] = candidates
    require({k: len(v) for k,v in found.items()} ==
            dict(outer=2, inner=0, wait=10, sleep=23, timer=35, handle=49), 'candidate counts')
    require(found['outer'] == OUTER.keys(), 'split polls')
    return found


def bindings(im, obj, sec, a, kind, names, found, labels):
    rows = []
    for p,k,d,(n,sc,v) in obj.operands(sec):
        dest = cal['disp'](im,a+p)
        label = symbol(obj,n,sc)
        require(d == -4, 'operand addend')
        edge = dict(offset=p, destination=dest, symbol=label)
        rows.append(edge)
        if k == 9:
            address, part = GOT[dest]
            require(part in label and im.relative()[dest] == address and
                    labels.setdefault(dest,label) == label, 'GOT')
            edge['resolved'] = address
        elif k == 4 and dest == 0x63f0a50:
            require(scheduled['reg']['bucket']['plt_import'](im,dest) == label == '_Unwind_Resume', 'resume')
        elif kind == 'outer' and k == 2:
            table, _, _, location, _ = OUTER[a]
            if p == 20:
                require(dest == table and len(obj.data[sc]) == 16, 'state table extent')
                jt = cal['jump_table'](im,dest,obj,sc,a,names[kind])
                require([dest+offset-a for _,offset in jt['signed_offsets']] == [33,190,177,71],
                        'state destinations')
                edge['table'] = jt
            else:
                loc = cal['location'](im,dest,obj,sc,v,{})
                require(dest == location and p in (180,193) and
                        im.location(dest,im.relative()) == ('base/src/lu.rs',63,46)
                        and loc['source'] == ['timer/scheduled.rs',21,92], 'wait location')
                edge['location'] = loc
        else:
            require(k == 4, 'callee kind')
            if kind == 'outer':
                _, inner, timer, _, wait = OUTER[a]
                child, expected = {79: ('inner',inner), 153: ('timer',timer),
                                   211: ('timer',timer), 248: ('wait',wait)}[p]
                require(dest == expected, 'poll edge')
            else:
                child = 'handle' if kind == 'timer' else 'timer'
            require(label == names[child] and (child == 'inner' or dest in found[child]), 'release edge')
            edge['child'] = child
    return rows


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Offline build a', 'Checked 105 opcode mutations, 508 operand redirects and 8 table mutations.', "New {'bytes': 7860, 'raw_equal_bytes': 6440, 'relocation_bytes': 1548, 'non_relocation_bytes': 6312, 'equal_non_relocation_bytes': 6312, 'windows': 85, 'raw_equal_windows': 0, 'relocation_qualified_windows': 85}", "{'scheduler handle release': 33, 'timer entry release': 30, 'Sleep release': 17, 'timer wait release': 4, 'zero bypass and timer poll': 1}", "Rechecked {'offset-aligned': 15, 'extent-mismatch': 5}", 'Unbound handle candidates 14', 'Unmatched inner polls [(772, 784), (772, 784)]', 'Offline build b', 'Checked 105 opcode mutations, 508 operand redirects and 8 table mutations.', "New {'bytes': 7860, 'raw_equal_bytes': 6440, 'relocation_bytes': 1548, 'non_relocation_bytes': 6312, 'equal_non_relocation_bytes': 6312, 'windows': 85, 'raw_equal_windows': 0, 'relocation_qualified_windows': 85}", "{'scheduler handle release': 33, 'timer entry release': 30, 'Sleep release': 17, 'timer wait release': 4, 'zero bypass and timer poll': 1}", "Rechecked {'offset-aligned': 15, 'extent-mismatch': 5}", 'Unbound handle candidates 14', 'Unmatched inner polls [(772, 784), (772, 784)]']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'

EXPECTED_BUILD_SH_EXACT = ['#!/usr/bin/env bash', 'set -eu', 'out=$1', 'd=$2', 't=$3', 'mkdir -p "$out"', 'cp research/work-items/RE-001-node115-foundation-timer/driver.rs "$out/"', '# Include the module in the probe to take the private inner poll address.', 'sed \'s|^//!|//|\' src/node115-base/src/scheduled.rs > "$out/scheduled.rs"', 'rustc +1.95.0 --crate-name sched --edition=2024 -C opt-level=3 -C overflow-checks=yes \\', '    -C relocation-model=pie -C codegen-units=8 -C lto=thin -C llvm-args=-import-instr-limit=0 \\', '    -C save-temps --out-dir "$out" --remap-path-prefix "$out=timer" \\', '    -L "dependency=$d" -L "dependency=$t" \\', '    --extern "tokio=$(echo "$t"/libtokio-*.rlib)" \\', '    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$out/driver.rs"']

def build_sh_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_BUILD_SH_EXACT else 'build.sh'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    if build_sh_exact_mismatch(open(_exact_dir / 'build.sh').read().splitlines()):
        raise AssertionError('build.sh exact mismatch')
    index, names = inputs(directory)
    found = match(im,index,names)
    handles = {cal['disp'](im,a+102) for a in found['timer']}
    require(len(handles) == 35 and handles <= found['handle'], 'handle destinations')
    unbound = sorted(found['handle']-handles)
    found['handle'] = handles
    rows, source, labels = {}, bytearray(), {}
    for kind, addresses in found.items():
        name = names[kind]
        obj, sec = index[name]
        for a in sorted(addresses):
            row, body = cal['body_record'](im,a,name,index)
            links = bindings(im,obj,sec,a,kind,names,found,labels)
            require(len(links) == len(row['relocations']) and row['comparison']['relocation_qualified'],
                    'coverage')
            rows[a] = dict(**row, source_offset=len(source), method=KINDS[kind][2],
                           dependency=None if kind == 'outer' else 'rust-core', bindings=links)
            source.extend(body)
    for kind in ('outer','sleep','wait'):
        for a in found[kind]:
            dest = [e['destination'] for e in rows[a]['bindings'] if e.get('child')=='timer']
            require(len(dest)==2 and dest[0]==dest[1], 'unwind and normal timer')
            if kind == 'outer':
                other = rows[OUTER[a][-1]]
                require(dest == [e['destination'] for e in other['bindings'] if e.get('child')=='timer'],
                        'nested release')
    registry = json.loads((HERE.parents[1]/'byte-windows.json').read_bytes())
    prior = {r['start']:r for r in registry['windows'] if r['target']=='node115'
             and r['evidence'] != str((HERE/'records.json').relative_to(HERE.parents[2]))}
    records, rechecked = [], []
    for a, row in sorted(rows.items()):
        if a in prior:
            require(row['target_body_sha256']==prior[a]['target_body_sha256'] and
                    row['end']==prior[a]['end'], 'prior interval')
            rechecked.append(dict(**row, prior=prior[a]['id'],
                                  mode=prior[a].get('comparison_mode','offset-aligned')))
        else:
            records.append(row)
    incoming = []
    for site, parent in CALLERS.items():
        start,end = im.exact_fde(parent)
        require(start <= site <= end-5 and read(im,site,1)==b'\xe8' and
                cal['disp'](im,site+1)==0x2d4f790, 'caller')
        incoming.append(dict(site=site, parent=parent, code=read(im,site,5).hex()))
    gaps = []
    for _,inner,*_ in OUTER.values():
        row, body = cal['body_record'](im,inner,names['inner'],index)
        gaps.append(dict(**row,source_hex=body.hex()))
    return dict(target_sha256=SHA256, records=records, rechecked=rechecked, incoming=incoming,
                unbound_handles=unbound, unmatched=gaps), source


def controls(im, data, code):
    from copy import copy
    changed = copy(im)
    changed.blob = bytearray(im.blob)
    redirects = jumps = 0
    for row in data['records']+data['rechecked']:
        a, off = row['start'], row['source_offset']
        target = bytearray.fromhex(row['target_hex'])
        raw = code[off:off+len(target)]
        target[0] ^= 1
        require(not compare(raw,target,row['relocations'])['relocation_qualified'], 'opcode')
        for link in row['bindings']:
            pos = im.offset(a+link['offset'])
            changed.blob[pos] ^= 1
            require(cal['disp'](changed,a+link['offset']) != link['destination'], 'undetected redirect')
            redirects += 1
            changed.blob[pos] ^= 1
            if 'table' in link:
                table = link['destination']
                for index, expected in link['table']['signed_offsets']:
                    pos = im.offset(table+index)
                    changed.blob[pos] ^= 1
                    require(struct.unpack('<i', read(changed,table+index,4))[0] != expected, 'jump')
                    jumps += 1
                    changed.blob[pos] ^= 1
    print(f'Checked 105 opcode mutations, {redirects} operand redirects and {jumps} table mutations.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--save', action='store_true')
    args = parser.parse_args()
    image = load_image()
    data, code = verify(image,args.directory)
    controls(image,data,code)
    for filename, contents in [('records.json', json.dumps(data,indent=2)+'\n'),
                               ('rebuilt.hex', code.hex()+'\n')]:
        path = HERE/filename
        if args.save:
            path.write_text(contents)
        else:
            require(path.read_text() == contents, f'changed {filename}')
    print('New',summarize([r['comparison'] for r in data['records']]))
    print(dict(Counter(r['method'] for r in data['records'])))
    print('Rechecked',dict(Counter(r['mode'] for r in data['rechecked'])))
    print('Unbound handle candidates',len(data['unbound_handles']))
    print('Unmatched inner polls',[(r['source_size'],r['end']-r['start']) for r in data['unmatched']])
