"""RE-012 gossip checkpoint lifecycle on Linux x86-64 node #115."""
import argparse
import json
from pathlib import Path
import struct
import sys
import subprocess

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[2]/'tools'), str(HERE.parent/'RE-002-node115-std-census'),
                str(HERE.parent/'RE-012-node115-gossip-evm-pages')]
from bole_rate115 import SHA256, load_image
from byte_progress import digest, require
from comparison import read, rel32
from paths import rebuild, EDGES, TEMPLATES
from flow import replay

SLOTS = {
    0x64e0928:0x1500a60, 0x64e0950:0x1500d20, 0x64e09e0:0x1505a50, 0x64e09e8:0x15024a0,
    0x64e6f68:0x5d34700, 0x64e6f90:0x5d33cb0, 0x64e20f8:0x5d35a10, 0x64e6c58:0x5d35660,
    0x64e7378:0x5d34c50, 0x64e7380:0x5d34c70, 0x64e4fb8:0x5d35930,
    0x64df6f0:0x1680500, 0x64df6e8:0x141e3a0, 0x64df720:0x167fa70, 0x64df4a0:0x635de30,
    0x64df678:0x141d8f0, 0x64e0a98:0x1689420, 0x64e2078:0x1696db0, 0x64e0940:0x5c8f4c0,
}
BINDINGS = {
    0x2ad8fcb:0x25d3e50, 0x2ad8fde:0x64e0928, 0x2ad9013:0x605c5e, 0x2ad907b:0x6447c98,
    0x2ad90ac:0x64e0928, 0x2ad90c6:0x4659e8, 0x2ad90dc:0x1561530,
    0x2ad9155:0x64e6c58, 0x2ad918a:0x64e7378, 0x2ad9197:0x64e7380, 0x5d34c74:0x60b2170,
    0x2ad91b3:0x1692ab0, 0x2ad9210:0x64e2078, 0x2ad921f:0x43aa84, 0x2ad9231:0x64df6e8,
    0x2ad9269:0x2a0e110, 0x2a0e23f:0x64e0940, 0x2a0e318:0x6026d8, 0x2a0e327:0x2a0e800,
    0x2a0e81e:0x6012ec, 0x2a0e845:0x64e6f90, 0x3d5f2c3:0x64e6f90, 0x582896e:0x64e6f90,
    0x2ad93a3:0x605c55, 0x2ad9527:0x26ff830, 0x2adbd48:0x2a0e680, 0x2adbd62:0x2ad9366,
    0x2ad965e:0x64e6f68, 0x2ad9724:0x25d3e50, 0x2ad9749:0x1696b90,
    0x2ad975e:0x63fc108, 0x2ad9768:0x64e09e0, 0x2ad9905:0x458040,
    0x2adb35b:0x44bc35, 0x2adb3bb:0x2a98450, 0x2adb3e6:0x64e4fb8, 0x2adb3f7:0x2ad9a8c,
    0x2ad9a4d:0x2a98450, 0x2ad9a7b:0x64e4fb8, 0x2ad9ac9:0x2ad9d9c,
    0x2ad9ce5:0x44bbe7, 0x2ad9d52:0x64e0928, 0x2ad9d6c:0x4659e8, 0x2ad9d82:0x1561530,
    0x2a9846c:0x64e20f8, 0x1696be7:0x6408c50, 0x1696bf2:0x47b450, 0x1696c02:0x64df720,
    0x1696c34:0x64df678, 0x1696c61:0x442eac, 0x1696c70:0x64df6e8, 0x1696de9:0x459a58,
    0x1505a69:0x64e0950, 0x1505afa:0x64e0928, 0x1505b1c:0x64e0940, 0x1505b37:0x64e09e8,
    0x2cadc0b:0x25d3e50, 0x2cade55:0x1692ab0, 0x2cadefc:0x2a0e110,
    0x2cb10ee:0x64e6f68, 0x2cb11ad:0x25d3e50, 0x2cb11cf:0x1696b90, 0x2cb11e8:0x64e09e0,
    0x5a653d2:0x1692ab0, 0x5a695e8:0x64e6f68,
}
# Selected spans, inclusive instruction addresses.
SPANS = """
2a0e22c-2a0e248 2a0e2fb-2a0e340 2a0e51e-2a0e52e 2a0e80e-2a0e860 2a98459-2a98475
5d34c54-5d34c57 60b2174-60b21e9 5d34708-5d347da 1696be0-1696c76 1696db0-1696df8
141d92f-141d933 141d9c4-141da08 1500b1a-1500b28 1500dda-1500de8 1505a50-1505b67
15024b1-15024c2 1502547-1502566 2adb117-2adb121 2adae38 2adb3b4-2adb3f7
"""


def verify(folders):
    im = load_image()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    spans = [[int(v,16) for v in word.split('-')] for word in SPANS.split()]
    starts = {im.fde(pc)[0] for pc in [*BINDINGS, *(s[0] for s in spans)]}
    starts.update(SLOTS.values())
    whole = {*EDGES,0x1692ab0,0x1692bf0,0x1692890}
    starts.update(whole)
    fdes, code, selected = {}, {}, set()
    for start in sorted(starts):
        _,end = im.exact_fde(start)
        raw = read(im,start,end-start)
        fdes[hex(start)] = dict(end=hex(end),file_offset=im.offset(start),sha256=digest(raw))
        insns = list(md.disasm(raw,start))
        require(sum(op.size for op in insns)==len(raw), f'FDE {start:#x}')
        code.update({op.address:op for op in insns})
        if start in whole:
            selected.update(op.address for op in insns)
    for span in spans:
        lo,hi = span[0],span[-1]
        require(lo in code and hi in code and im.fde(lo)==im.fde(hi), f'span {lo:#x}..{hi:#x}')
        selected.update(a for a in code if lo<=a<=hi)
    for pc,dst in BINDINGS.items():
        op = code[pc]
        operand = pc+op.size+op.disp if 'rip' in op.op_str else op.operands[-1].imm
        require(operand==dst, f'edge {pc:#x}')
        selected.add(pc)
    rel = im.relative()
    for slot,expected in SLOTS.items():
        require(rel[slot]==expected, f'slot {slot:#x}')
    paths,source = rebuild(im,folders,code)
    expected, visited, controls = replay(code)
    selected |= visited
    for folder in folders:
        fresh = subprocess.check_output([folder/'replay'], text=True,timeout=90)
        require(fresh == (folder/'observed.txt').read_text() == expected, 'event traces')
        print(folder, len(fresh.splitlines()), 'event traces and next frames agree')
    literals = {**TEMPLATES,0x4659e8:b'remove_dir',0x459a58:b'EvmState',0x605c55:b'EvmKvsMsg',
                0x442eac:b'\xc0\x15/CHECKPOINT_COMPLETE_\xc0\0',0x458040:b'received rocksdb from tcp stream',
                0x605c5e:b'receiving evm kvs for checkpoint that already exists'}
    for a,value in literals.items():
        require(read(im,a,len(value))==value, f'literal {a:#x}')
    for a,parts in [(0x44bc35,[b'checkpoint_bundle_dir',b'total_read_duration',b'compact_duration',b'elapsed']),
                    (0x44bbe7,[b'checkpoint_dir',b'tcp_stream.peer_addr()'])]:
        literals[a] = read(im,a,200).split(b'\0')[0]+b'\0'
        require(all(word in literals[a] for word in parts), 'diagnostic')
    def imm(a):
        selected.add(a)
        return code[a].operands[-1].imm
    def disp(a):
        selected.add(a)
        return code[a].disp
    require(imm(0x2ad90d5)==imm(0x2ad9d7b)==10 and disp(0x2ad9d3e)==disp(0x2ad9098)==disp(0x2ad8fd0)==0x5b8
            and disp(0x2ad9d45)==disp(0x2ad909f)==disp(0x2ad8fd7)==0x5c0, 'cleanup path')
    require(imm(0x1500b1a)==imm(0x1500dda)==0xf000 and imm(0x1500b23)==0x4000 and
            imm(0x1500de3)==0x8000 and code[0x1500b28].mnemonic==code[0x1500de8].mnemonic=='sete','modes')
    require(disp(0x2ad9130)==disp(0x2ad919d)==disp(0x2ad970e)==0x5e8 and
            disp(0x2ad9137)==disp(0x2ad91a4)==disp(0x2ad9715)==0x5f0, 'height and home')
    require(imm(0x2ad91cf)==imm(0x2ad9741)==2 and imm(0x1696be4)==3 and
            rel[0x6408c60]==0x459a58 and int.from_bytes(read(im,0x47b460,8),'little')==imm(0x1696df0)==8,
            'selector and width')
    text = literals[0x459a58]
    require(len(text)<imm(0x141d92f) and max(text)<128 and code[0x141d9f1].mnemonic=='setb'
            and code[0x141d9f9].mnemonic=='xor','scalar uppercase')
    upper = bytes(x ^ ((((x+disp(0x141d9ea))&255)<imm(0x141d9ed)) << imm(0x141d9f5)) for x in text)
    require(upper==b'EVMSTATE', 'suffix')
    require(imm(0x1505b27)==1 and code[0x1505b2c].op_str=='esi, esi' and
            code[0x1505b2c].mnemonic=='xor' and code[0x150255a].op_str=='rcx, r13','empty marker write')
    require(im.location(0x63fc108,rel)==('base/src/fu.rs',256,23) and
            im.location(0x6447c98,rel)==('node/src/evm_kvs.rs',117,9),'locations')
    selector = read(im,0x6026d8,1)[0]
    table = read(im,0x6012ec+4*selector,4)
    require(selector==0 and 0x6012ec+struct.unpack('<i',table)[0]==0x2a0e82e,'open jump table')
    require(imm(0x2ad9185)==1 and code[0x5d34c57].mnemonic=='setne' and
            imm(0x2a0e811)==imm(0x2a0e1f5)==imm(0x2ad9276)==-(1<<63),'open result')
    require(disp(0x2a0e52e)==disp(0x2a98468)==0x30 and disp(0x2adbd34)+0x30==disp(0x2ad964e)==0x678
            and disp(0x5d34741)==0x230,'handle and compaction')
    for pc,reg in zip([0x2ad9655,0x2ad9657,0x2ad9659,0x2ad965b],['esi','edx','ecx','r8d']):
        require(code[pc].mnemonic=='xor' and code[pc].op_str==reg+', '+reg,'unbounded')
    require(disp(0x2ad9705)==disp(0x2adb261)==0x8c0 and disp(0x2adb269)==0x1a0,'compact duration')
    for pc in [0x2ad90ec,0x2ad9779,0x2ad9d92]:
        require(code[pc].mnemonic=='call' and code[pc].op_str=='qword ptr [rcx]','error disposal')
    require(imm(0x2ad9a81)==0x3e and imm(0x2adb3ec)==imm(0x2ad9ac1)==0x44,'result tags')
    result = dict(target_sha256=SHA256,capstone=cs.__version__,fdes=fdes,**paths,
                  calls_and_data={hex(a):hex(b) for a,b in BINDINGS.items()},
                  slots={hex(a):hex(b) for a,b in SLOTS.items()},
                  locations={hex(a):im.location(a,rel) for a in (0x63fc108,0x6447c98)},
                  literals={hex(a):v.hex() for a,v in literals.items()},open_case_zero=table.hex(),
                  marker_suffix=upper.decode(),branch_controls=controls,trace_cases=len(expected.splitlines()),
                  instructions={hex(a):[code[a].bytes.hex(),code[a].mnemonic+' '+code[a].op_str]
                                for a in sorted(selected)})
    return result, source, expected


if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('folders',nargs=2,type=Path)
    ap.add_argument('--write',action='store_true')
    args=ap.parse_args()
    result,source,expected=verify(args.folders)
    for name,data in [('records.json',json.dumps(result,indent=2)+'\n'),('rebuilt.hex',source.hex()+'\n'),
                      ('cases.txt',expected)]:
        if args.write:
            (HERE/name).write_text(data)
        require((HERE/name).read_text()==data,'drift '+name)
    print(SHA256,{k:len(result[k]) for k in ['fdes','instructions','calls_and_data','slots','branch_controls']})
    for rec in result['records']:
        print(hex(rec['start']),rec['comparison'])
