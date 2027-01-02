"""RE-010 #3914. Static record decision paths, including shared exits."""
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'tag95-initial-cursors'))
from check import decode, images, md

# Half-open offsets. The third field is the Rust start.
REGIONS = {
    '4same': [(0x4e2,0x521,0x4b2),(0x5b1,0x5c0,0x561)],
    '5order': [(0x530,0x562,0x500),(0x60,0x81,0x60),(0x60b,0x61a,0x5b9)]
}


def lanes(body,start):
    # Each predicate is the set of byte equalities required for an FF lane.
    vectors = {}
    pc = start
    for op in 'movdqu movdqu pcmpeqb movd movd pcmpeqb pand pmovmskb'.split():
        i = body[pc]
        if not (i.mnemonic == op):
            raise AssertionError()
        pc += i.size
        dst,src = i.operands
        if op in ('movdqu','movd'):
            m = src.mem
            if not (not m.index and not m.segment):
                raise AssertionError()
            vectors[dst.reg] = [(i.reg_name(m.base),m.disp+j) for j in range(src.size)] + [None]*(16-src.size)
        elif op == 'pcmpeqb':
            terms = []
            for a,b in zip(vectors[dst.reg],vectors[src.reg],strict=True):
                if a is None and b is None:
                    terms.append(set())
                else:
                    if not (a[0]=='rbp' and b==('rax',a[1])):
                        raise AssertionError()
                    terms.append({a[1]})
            vectors[dst.reg] = terms
        elif op == 'pand':
            vectors[dst.reg] = [a|b for a,b in zip(vectors[dst.reg],vectors[src.reg],strict=True)]
        else:
            mask = vectors[src.reg]
    if not (set.union(*mask)==set(range(20))):
        raise AssertionError()
    if not (body[pc].op_str=='eax, eax' and body[pc].mnemonic=='xor'):
        raise AssertionError()
    cmp = body[pc+body[pc].size]
    if not (cmp.mnemonic=='cmp' and cmp.operands[0].reg==dst.reg and cmp.operands[1].imm==65535):
        raise AssertionError()
    print('mask obligations',list(map(sorted,mask)))


def imports(obj):
    table = subprocess.check_output(['objdump','-r',obj],text=True)
    section, = [s for s in table.split('\n\n') if '5order' in s and 'memcmp' in s]
    rel, = [s for s in section.splitlines() if 'memcmp' in s]
    if not (rel.split()==['0000000000000502','R_X86_64_GOTPCREL','memcmp-0x0000000000000004']):
        raise AssertionError()
    dynamic = subprocess.check_output(['objdump','-R','artifacts/node/115/hl-node'],text=True)
    slot, = [s for s in dynamic.splitlines() if s.startswith('00000000064dfb50')]
    if not (slot.split()[1:]==['R_X86_64_GLOB_DAT','memcmp@GLIBC_2.2.5']):
        raise AssertionError()
    header, = [line for line in section.splitlines() if '5order' in line]
    print(header,rel,slot)


def verify(symbol,base,t,c,show):
    mapping = {0x50:0x50} if symbol=='4same' else {0x81:0x81}
    pairs = []
    for start,end,other in REGIONS[symbol]:
        mapping[start] = other
        x = start
        while x < end:
            u,v = t[x],c[other+x-start]
            if not (u.size==v.size or (symbol=="4same" and x==0x51c and (u.size,v.size)==(5,2))):
                raise AssertionError()
            pairs.append((u,v))
            x += u.size
        if not (x==end):
            raise AssertionError()
    for u,v in pairs:
        left,right = u.bytes,v.bytes
        if u.mnemonic.startswith('j'):
            if u.size!=v.size:
                if not (u.mnemonic==v.mnemonic=="jmp" and (left[0],right[0])==(0xe9,0xeb)):
                    raise AssertionError()
            else:
                if not (left[:u.imm_offset]==right[:v.imm_offset] and u.imm_size==v.imm_size):
                    raise AssertionError()
            if not (mapping[u.operands[0].imm]==v.operands[0].imm):
                raise AssertionError()
        elif u.mnemonic=='call':
            if not (symbol=='5order' and v.address==0x500):
                raise AssertionError()
            if not (left[:2]==right[:2]==bytes.fromhex('ff15') and v.disp==0):
                raise AssertionError()
            if not (base+u.address+u.size+u.disp==0x64dfb50):
                raise AssertionError()
        elif symbol=='4same' and u.address in (0x501,0x507):
            if not (u.mnemonic==v.mnemonic and u.op_str.replace('edx','esi')==v.op_str):
                raise AssertionError()
            if not (u.modrm_offset==v.modrm_offset>0):
                raise AssertionError()
            if not ([a^b for a,b in zip(left,right)]==[(32 if u.address==0x501 else 4) if k==u.modrm_offset else 0 for k in range(u.size)]):
                raise AssertionError()
        else:
            if not (left==right):
                raise AssertionError()
        if show:
            print(hex(base+u.address),left.hex(),u.mnemonic,u.op_str or '-',
                  hex(v.address),right.hex(),v.mnemonic,v.op_str or '-')
    return pairs


obj = Path(sys.argv[1])
for symbol,base,target,rust in images(obj):
    t,c = decode(target),decode(rust)
    if symbol=='4same':
        lanes(t,0x4e2)
        lanes(c,0x4b2)
    else:
        imports(obj)
    entry,tag = (0x50,'r12, 2') if symbol=='4same' else (0x81,'rcx, 2')
    if not (t[entry].bytes==c[entry].bytes and t[entry].mnemonic=='cmp' and t[entry].op_str==tag):
        raise AssertionError()
    print('loop',hex(base+entry),hex(entry),t[entry].bytes.hex(),tag)
    pairs = verify(symbol,base,t,c,True)
    controls = 0
    for u,v in pairs:
        for body,i in ((t,u),(c,v)):
            for k in range(i.size):
                data = bytearray(i.bytes)
                data[k] ^= 1
                changed = list(md.disasm(bytes(data),i.address))
                if len(changed)==1 and changed[0].size==i.size:
                    body[i.address] = changed[0]
                    try:
                        verify(symbol,base,t,c,False)
                    except (AssertionError,KeyError):
                        pass
                    else:
                        raise AssertionError(('miss',hex(i.address),k))
                    finally:
                        body[i.address] = i
                controls += 1
    print(symbol,'instructions',len(pairs),'raw equal bytes',
          sum(a==b for u,v in pairs if u.size==v.size for a,b in zip(u.bytes,v.bytes)),
          'of',sum(u.size for u,v in pairs if u.size==v.size),"extents",sum(u.size for u,v in pairs),sum(v.size for u,v in pairs),'controls',controls)
