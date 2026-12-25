"""Read both post-link envelopes from the complete link capture."""
from pathlib import Path
import sys
import capstone
from capture_tx import HERE, c, require, sha
from verify_lld import get


def main():
    folder = Path(sys.argv[1]) if len(sys.argv)>1 else HERE
    data = c.read(folder,'links')
    reader = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for key in ('vec2','vec3'):
        packet = data[key]
        block = packet['links'][3]
        edge = get(block,0x31)
        require(get(block,0x161)['to']==edge['to'],'different reached helpers')
        addr = int(edge['to'],16)
        raw = bytes.fromhex(edge['rejected_code'] if key=='vec2' else packet['links'][4]['code'])
        require(sha(raw)==edge['linked_sha256'],'wrong envelope')
        insns = list(reader.disasm_lite(raw,addr))
        require(sum(n for _,n,_,_ in insns)==len(raw),'incomplete decode')
        print(key,hex(addr),len(raw),'bytes',sha(raw))
        compares = []
        for j,(pc,n,op,arg) in enumerate(insns):
            if op=='lea' and arg=='ecx, [rax - 2]':
                require(insns[j+1][2:]==('cmp','ecx, 2') and insns[j+2][2]=='jb','state check')
                compares.append(pc-addr)
            if pc-addr<0x90:
                print(f'  +{pc-addr:03x} {op:8} {arg}')
        require(compares==([0x72] if key=='vec2' else [0x36,0x5c,0x82]),'state test sites')
        print('range checks',list(map(hex,compares)))


if __name__=='__main__':
    main()
