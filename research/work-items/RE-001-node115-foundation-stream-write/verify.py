"""RE-001. Buffered record append and flush decision on node #115."""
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
WRITE = 0x14c37f0
OPERANDS = [0x14c3950,0x64df508,0x64e0008,0x14c3950,0x1533e80,0x14c4d00,0x64e0010,0x14c4d00]
SLOTS = {0x64e0008:0x154ce40,0x64e0010:0x1533d60}
CALLEES = {0x14c3950:('5Liner6writer17',498,354),0x154ce40:('9FlushGate4tick17',345,416),
           0x1533e80:('9flush_buf17',346,346),0x14c4d00:('drop_in_place$LT$std..io..error',173,209),
           0x1533d60:('14write_all_cold17',693,277)}


def calls(im):
    text = im.named['.text']
    base = text['address']
    code = read(im,base,text['size'])
    decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    i = -1
    edges = {}
    while (i:=code.find(b'\xe8',i+1))>=0 and i+5<=len(code):
        pc = base+i
        if pc+5+struct.unpack_from('<i',code,i+1)[0]!=WRITE:
            continue
        a = im.fde(pc)[0]
        insns = decoder.disasm_lite(read(im,a,pc+5-a),a)
        require(any(ip==pc and n==5 and op=='call' and int(arg,16)==WRITE
                    for ip,n,op,arg in insns),'decoded direct call')
        require(hex(a) not in edges,'one site per caller')
        edges[hex(a)] = hex(pc)
    require(len(edges)==96,'incoming calls')
    return edges


def boundaries(im):
    decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    insns = {}
    for a in (WRITE,0x1533d60):
        body = read(im,a,im.exact_fde(a)[1]-a)
        insns.update({pc:(op,arg) for pc,_,op,arg in decoder.disasm_lite(body,a)})
    checks = {0x14c3819:('cmp','r15, rax'),0x14c381c:('jae','0x14c3879'),
              0x1533d81:('cmp','rdx, rcx'),0x1533d84:('jbe','0x1533d9a'),
              0x1533d9a:('cmp','r14, rax'),0x1533d9d:('jae','0x1533dc4'),
              0x14c388b:('je','0x14c3838'),0x14c3899:('jmp','0x14c3838')}
    require(all(insns[pc]==v for pc,v in checks.items()),'capacity and error branches')
    return {hex(pc):v for pc,v in checks.items()}


EXPECTED_SUPPORT_RS_EXACT = ['#![forbid(unsafe_code)]', 'use std::{', '    fs::File,', '    io::{BufWriter, Write},', '};', '', '#[path = "../../../src/node115-base/src/cadence.rs"]', 'mod cadence;', 'pub use cadence::FlushGate;', '', '// Instantiate the buffered write in the same dependency as the gate.', 'pub fn write(writer: &mut BufWriter<File>, record: &[u8]) -> std::io::Result<()> {', '    writer.write_all(record)', '}']

def support_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_SUPPORT_RS_EXACT else 'support.rs'

EXPECTED_MAIN_RS_EXACT = ['#![forbid(unsafe_code)]', '#[path = "../../../src/node115-base/src/build_mode.rs"]', 'pub mod build_mode;', 'use support as cadence;', '#[path = "../../../src/node115-base/src/liner.rs"]', 'pub mod liner;', 'include!("../../../src/node115-base/src/record_writer.rs");', '#[global_allocator]', 'static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', 'fn main() {', '    use std::{', '        fs::File,', '        hint::black_box,', '        io::{BufWriter, Error},', '    };', '    black_box(support::write as *const ());', '    black_box(RecordWriter::write_record as *const ());', '    black_box(BufWriter::<File>::flush as *const ());', '    black_box(std::ptr::drop_in_place::<Error> as *const ());', '}']

def main_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_MAIN_RS_EXACT else 'main.rs'


def verify(im,directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if support_rs_exact_mismatch(open(_exact_dir / 'support.rs').read().splitlines()):
        raise AssertionError('support.rs exact mismatch')
    if main_rs_exact_mismatch(open(_exact_dir / 'main.rs').read().splitlines()):
        raise AssertionError('main.rs exact mismatch')
    callers = calls(im)
    thresholds = boundaries(im)
    index,_ = worker['release']['inputs'](directory)
    name, = [n for n in index if '12RecordWriter12write_record17' in n]
    b,s = index[name]
    raw = b.data[s]
    masks = fields(b,s)
    end = im.exact_fde(WRITE)[1]
    linked = read(im,WRITE,end-WRITE)
    metrics = compare(raw,linked,masks)
    require(len(raw)==171 and metrics['relocation_qualified'],'write')
    helpers,negative = {},{}
    imports = liner['imports'](im)
    links = []
    for (pos,kind,add,(label,_,val)),dest in zip(b.operands(s),OPERANDS,strict=True):
        require(add==-4 and val==0 and liner['destination'](linked,WRITE,pos)==dest,'operand binding')
        link = dict(offset=pos,destination=dest,symbol=label)
        if dest==0x64df508:
            require(kind==9 and label==imports[dest]=='memcpy','copy')
        else:
            a = SLOTS.get(dest,dest)
            if dest in SLOTS:
                require(kind==9 and im.relative()[dest]==a,'slot')
            else:
                require(kind==4,'direct call')
            marker,actual,expected = CALLEES[a]
            sym = label.removeprefix('.text.')
            require(marker in sym,'helper symbol')
            owner,sec = index[sym]
            data = owner.data[sec]
            length = im.exact_fde(a)[1]-a
            target = read(im,a,length)
            fixups = fields(owner,sec)
            require((len(data),length)==(actual,expected),'helper widths')
            item = dict(symbol=sym,source_hex=data.hex(),relocations=fixups,
                        target_size=length,target_body_sha256=digest(target))
            link.update(callee=a,symbol=sym)
            if actual==expected:
                item['comparison'] = compare(data,target,fixups)
                require(item['comparison']['relocation_qualified'],'flush buffer')
                helpers[hex(a)] = item
            else:
                negative[hex(a)] = item
        damaged = bytearray(linked)
        damaged[pos] ^= 1
        require(liner['destination'](damaged,WRITE,pos)!=dest,'redirect control')
        links.append(link)
    for pos in (0x26,0x2c,0x47,0x4b,0x57,0x9b,0xa9):
        changed = bytearray(linked)
        changed[pos] ^= 1
        require(not compare(raw,changed,masks)['relocation_qualified'],'decision control')
    require(len(helpers)==1 and len(negative)==4,'support count')
    row = dict(start=WRITE,end=end,method='write buffered record',dependency=None,symbol=name,
               source_offset=0,source_body_sha256=digest(raw),target_body_sha256=digest(linked),
               comparison=metrics,relocations=masks,bindings=links)
    print('96 decoded direct calls, eight capacity and error instructions.')
    print('Rejected seven code changes and eight redirects.')
    print('Append',summarize([metrics]))
    print('Rechecked',summarize([x['comparison'] for x in helpers.values()]))
    print('Local helper widths',[(a,len(h['source_hex'])//2,h['target_size']) for a,h in negative.items()])
    return dict(target_sha256=SHA256,records=[row],rechecked=helpers,negative=negative,
                callers=callers,branches=thresholds),raw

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
