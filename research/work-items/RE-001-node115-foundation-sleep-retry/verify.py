"""RE-001. Shell wait retry policy, four caller schedules and error handling."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
worker = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lock-worker/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

read, fields = worker['read'], worker['fields']
liner = worker['release']['lock']['liner']
START = 0x1561970
CALLS = {
    0x1535d8f: (0x1535d50, 0x466aa8, 'rsp', '0x18'),
    0x154a9a3: (0x154a8a0, None, '[rsp + 0x10]', '0x28'),
    0x15a18e2: (0x15a12e0, 0x468ac0, '[rsp + 0x10]', '0x28'),
    0x5a368fe: (0x5a35f50, 0x466aa8, '[rsp + 0x160]', '0x178'),
}
DEFAULT = struct.pack('<3d', 0.001, 0.05, 1.0)
SLOW = struct.pack('<3d', 1.0, 3.0, 10.0)
TEMPLATE = b'\x14sleep_retry retried \xc0\x11 for sleep times \xc0\n last err \xc0\0'
DATA = {0x467738:DEFAULT, 0x467750:DEFAULT, 0x44b859:TEMPLATE, 0x459e70:struct.pack('<i',4)}
SLOTS = {
    0x64e0a20: (0x1535fd0, '4Spec4wait17'),
    0x64e0f70: (0x15ed960, '21duration_from_seconds17'),
    0x64dfc28: (0x1457050, 'Display$u20$for$u20$anyhow..Error'),
    0x64df6e8: (0x141e3a0, '12format_inner'),
    0x64e11f0: (0x5c754da, '13assert_failedll'),
    0x64df4c0: (0x1680cab, '16panic_in_cleanup'),
}
DIRECT = {0x15ebba0:'core..fmt..Display', 0x15eae30:'core..fmt..Debug', 0x14cbdd0:'3msg17h'}
DESTINATIONS = [0x63fe6a8,0x64e0a20,0x467738,0x467750,0x64e11e8,0x64e0f70,
                0x63fe6a8,0x64e0a20,0x15ebba0,0x15eae30,0x64dfc28,0x44b859,
                0x64df6e8,0x14cbdd0,0x459e70,0x64c3bc8,0x64e11f0,0x63f0a50,0x64df4c0]


def callers(im):
    section = im.named['.text']
    start = section['address']
    text = read(im,start,section['size'])
    pc = -1
    hits = set()
    while (pc:=text.find(b'\xe8',pc+1))>=0 and pc+5<=len(text):
        if start+pc+5+struct.unpack_from('<i',text,pc+1)[0] == START:
            hits.add(start+pc)
    require(hits==CALLS.keys(),'direct calls')
    decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    require(read(im,0x466ae3,17)==b'shell::wait_retry','operation label')
    rows = []
    for pc,(a,delays,spec,tag) in CALLS.items():
        require(im.fde(pc)[0]==a,'caller')
        ops = list(decoder.disasm_lite(read(im,a,pc+5-a),a))
        require(ops[-1][2:]==('call',hex(START)),'instruction boundary')
        setup = ops[-11:-1]
        operands = {arg for _,_,op,arg in setup if op in ('mov','lea','xor')}
        require({f'byte ptr [rsp + {tag}], 2','edx, 0x11',f'rdi, {spec}'}<=operands,f"spec {a:#x} {operands}")
        refs = {arg.split(',')[0]:loc+n+struct.unpack('<i',read(im,loc+n-4,4))[0]
                for loc,n,op,arg in setup if op=='lea' and '[rip ' in arg}
        require(refs.get('rsi')==0x466ae3,'label reference')
        if delays:
            require(refs['rcx']==delays and 'r8d, 3' in operands and read(im,delays,24)==SLOW,'slow')
        else:
            require(ops[-2][2:]==('xor','ecx, ecx'),'default')
        rows.append(dict(caller=hex(a),call=hex(pc),schedule=delays,
                         seconds=struct.unpack('<3d',SLOW if delays else DEFAULT),
                         setup_hex=read(im,setup[0][0],pc+5-setup[0][0]).hex()))
    return rows


def location(im, dest, obj, section):
    (p,k,d,(_,path,offset)), = obj.operands(section)
    _,size,line,col = struct.unpack('<QQII',obj.data[section])
    name = obj.data[path][offset+d:offset+d+size].decode()
    loc = im.location(dest,im.relative())
    require((p,k)==(0,1),'source location')
    if dest==0x63fe6a8:
        require(loc==('base/src/shell.rs',55,32) and Path(name).resolve()==HERE/'driver.rs' and
                Path(name).read_text().splitlines()[line-1][col-1:].startswith('wait()'),'wait site')
    else:
        require(dest==0x64c3bc8 and loc==('library/std/src/sys/thread/unix.rs',581,17)
                and name.endswith(loc[0]) and (line,col)==loc[1:],'sleep site')
    return dict(location=loc,source=[name,line,col])


def message(im):
    packet = HERE.parent/'RE-001-node115-foundation-time-errors'
    body, = [r for r in json.loads((packet/'records.json').read_text())['records']
             if r['start']==0x14cbdd0]
    off = body['source_offset']
    src = bytes.fromhex((packet/'rebuilt.hex').read_text())[off:off+110]
    require(digest(src)==body['source_body_sha256'] and
            compare(src,read(im,0x14cbdd0,110),body['relocations'])['relocation_qualified'],
            'standalone message')
    return digest(src)


EXPECTED_LIB_RS_EXACT = ['#![allow(dead_code)]', '#[path = "../../../src/node115-base/src/cadence.rs"]', 'pub mod cadence;', '#[global_allocator]', 'static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', 'pub struct Spec(pub String, pub u8);', 'impl Spec {', '    #[track_caller]', '    #[inline(never)]', '    pub fn wait(&self) -> anyhow::Result<()> {', '        std::hint::black_box((self, std::panic::Location::caller()));', '        std::hint::black_box(Ok(()))', '    }', '}']

def lib_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_LIB_RS_EXACT else 'lib.rs'

EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'build a', 'Four direct callers, two schedules, 19 checked operands, seven code mutations rejected.', "Retry {'bytes': 562, 'raw_equal_bytes': 488, 'relocation_bytes': 76, 'non_relocation_bytes': 486, 'equal_non_relocation_bytes': 486, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [36, 37, 38, 39, 47, 48, 49, 50, 104, 105, 106, 107, 125, 126, 127, 128, 152, 153, 154, 155, 167, 168, 169, 170, 293, 294, 295, 296, 299, 300, 301, 302, 358, 359, 360, 380, 381, 382, 400, 401, 402, 403, 412, 413, 414, 415, 428, 429, 430, 431, 438, 439, 440, 441, 486, 487, 488, 489, 493, 494, 495, 496, 508, 509, 510, 511, 552, 553, 554, 555, 558, 559, 560, 561], 'non_relocation_difference_offsets': []}", "New {'bytes': 615, 'raw_equal_bytes': 535, 'relocation_bytes': 84, 'non_relocation_bytes': 531, 'equal_non_relocation_bytes': 531, 'windows': 2, 'raw_equal_windows': 0, 'relocation_qualified_windows': 2}", "Rechecked {'bytes': 1182, 'raw_equal_bytes': 1082, 'relocation_bytes': 100, 'non_relocation_bytes': 1082, 'equal_non_relocation_bytes': 1082, 'windows': 6, 'raw_equal_windows': 0, 'relocation_qualified_windows': 6}", 'build b', 'Four direct callers, two schedules, 19 checked operands, seven code mutations rejected.', "Retry {'bytes': 562, 'raw_equal_bytes': 488, 'relocation_bytes': 76, 'non_relocation_bytes': 486, 'equal_non_relocation_bytes': 486, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [36, 37, 38, 39, 47, 48, 49, 50, 104, 105, 106, 107, 125, 126, 127, 128, 152, 153, 154, 155, 167, 168, 169, 170, 293, 294, 295, 296, 299, 300, 301, 302, 358, 359, 360, 380, 381, 382, 400, 401, 402, 403, 412, 413, 414, 415, 428, 429, 430, 431, 438, 439, 440, 441, 486, 487, 488, 489, 493, 494, 495, 496, 508, 509, 510, 511, 552, 553, 554, 555, 558, 559, 560, 561], 'non_relocation_difference_offsets': []}", "New {'bytes': 615, 'raw_equal_bytes': 535, 'relocation_bytes': 84, 'non_relocation_bytes': 531, 'equal_non_relocation_bytes': 531, 'windows': 2, 'raw_equal_windows': 0, 'relocation_qualified_windows': 2}", "Rechecked {'bytes': 1182, 'raw_equal_bytes': 1082, 'relocation_bytes': 100, 'non_relocation_bytes': 1082, 'equal_non_relocation_bytes': 1082, 'windows': 6, 'raw_equal_windows': 0, 'relocation_qualified_windows': 6}", 'test sleep_retry::tests::explicit_empty_schedule_runs_once_and_preserves_display ... ok', 'test sleep_retry::tests::success_does_not_consume_remaining_delays ... ok', 'test sleep_retry::tests::failed_attempt_replaces_previous_error_after_call ... ok', 'test sleep_retry::tests::default_waits_allow_three_retries ... ok', 'test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 47 filtered out; finished in 1.07s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(im,directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if lib_rs_exact_mismatch(open(_exact_dir / 'lib.rs').read().splitlines()):
        raise AssertionError('lib.rs exact mismatch')
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    incoming = callers(im)
    index,symbols = worker['release']['inputs'](directory)
    name, = [n for n in index if '11sleep_retry17h' in n]
    b,s = index[name]
    raw = b.data[s]
    end = im.exact_fde(START)[1]
    target = read(im,START,end-START)
    masks = fields(b,s)
    metrics = compare(raw,target,masks)
    require(len(raw)==562 and metrics['relocation_qualified'],'retry code')
    imports = liner['imports'](im)
    links = []
    records = []
    rechecked = []
    differences = {}
    code = bytearray()

    def record(a,method,sym,dep):
        owner,sec = index[sym]
        body = owner.data[sec]
        stop = im.exact_fde(a)[1]
        linked = read(im,a,stop-a)
        fixups = fields(owner,sec)
        if a in (0x14cbdd0,0x1535fd0):
            require((len(body),len(linked))==((100,110) if a==0x14cbdd0 else (30,1614)),'probe')
            differences[hex(a)] = dict(symbol=sym,source_hex=body.hex(),relocations=fixups,
                                        target_bytes=len(linked),target_sha256=digest(linked))
            if a==0x14cbdd0:
                differences[hex(a)]['standalone_sha256'] = message(im)
            return
        counts = compare(body,linked,fixups)
        require(counts['relocation_qualified'],method)
        row = dict(start=a,end=stop,method=method,symbol=sym,dependency=dep,
                   target_body_sha256=digest(linked),source_body_sha256=digest(body),
                   comparison=counts,relocations=fixups)
        if a in (START,0x5c754da):
            row['source_offset'] = len(code)
            records.append(row)
            code.extend(body)
        else:
            row['source_hex'] = body.hex()
            rechecked.append(row)

    record(START,'shell wait retry',name,None)
    checked = set()
    for (pos,kind,add,(label,sec,value)),dest in zip(b.operands(s),DESTINATIONS,strict=True):
        require(liner['destination'](target,START,pos)==dest,'operand')
        link = dict(offset=pos,destination=dest,symbol=label.split('.llvm.')[0])
        require(add==(20 if dest==0x467750 else -4),'addend')
        if dest in SLOTS or dest in DIRECT:
            if dest in SLOTS:
                a,marker = SLOTS[dest]
                require(kind==9 and im.relative()[dest]==a,'slot')
            else:
                a,marker = dest,DIRECT[dest]
                require(kind==(4 if a==0x14cbdd0 else 2),'direct')
            require(marker in label,'symbol')
            link['function'] = a
            if a not in checked:
                dep = ('vendored-crates' if 'anyhow' in label else
                       'rust-alloc' if a==0x141e3a0 else None if a==0x15ed960 else 'rust-core')
                record(a,'assert_failed<i32, i32>' if a==0x5c754da else marker,label,dep)
                checked.add(a)
        elif dest==0x64e11e8:
            require(kind==9 and imports[dest]==label=='clock_nanosleep','sleep import')
        elif dest==0x63f0a50:
            require(kind==4 and liner['bucket']['plt_import'](im,dest)==label=='_Unwind_Resume','plt')
        else:
            require(kind==2,'data kind')
            obj,section,off = (b,sec,value) if sec else symbols[label][:3]
            if dest in DATA:
                literal = DATA[dest]
                base = dest-add-4
                require(obj.data[section][off:off+len(literal)]==literal==read(im,base,len(literal)),
                        'data')
                link['literal_hex'] = literal.hex()
            else:
                require(off==0,'location offset')
                link.update(location(im,dest,obj,section))
        changed = bytearray(target)
        changed[pos] ^= 1
        require(liner['destination'](changed,START,pos)!=dest,'redirect')
        links.append(link)

    require(len(checked)==9 and len(rechecked)==6,'closure')
    records[0]['bindings'] = links
    for pos in (0x36,0x51,0x100,0x13a,0x145,0x14a,0x14e):
        changed = bytearray(target)
        changed[pos] ^= 1
        require(not compare(raw,changed,masks)['relocation_qualified'],'control')
    print('Four direct callers, two schedules, 19 checked operands, seven code mutations rejected.')
    print('Retry',metrics)
    print('New',summarize([r['comparison'] for r in records]))
    print('Rechecked',summarize([r['comparison'] for r in rechecked]))
    return dict(target_sha256=SHA256,records=records,rechecked=rechecked,
                differences=differences,callers=incoming),code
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
