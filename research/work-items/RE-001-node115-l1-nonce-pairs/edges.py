"""Trace the decoded value to both paired call sites and the nonce invariant."""
import struct
from nonce import A,P,SEQ,COPIED,ROOT,own,sha,check,capstone,sys

sys.path.insert(0,str(ROOT/'research/work-items/RE-001-node115-l1-ownership'))
import inventory as inv

PAIR, DECODER = 0x4bbfaa0, 0x5b07c50


def main():
    im,fdes,rows = own.graph(2)
    check(sha(im.data)==own.SHA,'node')
    ends = dict(fdes)
    edges,inc,loc,names,slots,outside = inv.graph(im,ends,rows)
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    def read(a,n):
        i = im.offset(a)
        return im.data[i:i+n]
    print(own.SHA,len(ends))
    for a,parents in [(P,[0x4a92560]),(SEQ,[P]),(COPIED,[P]),(A,[SEQ,COPIED]),
                      (PAIR,[SEQ]),(DECODER,[PAIR])]:
        check(not slots[a] and inc[a]=={(src,'B') for src in parents},hex(a))
        print(hex(a),hex(ends[a]),sha(read(a,ends[a]-a)))
        for src in parents:
            calls = [pc for pc,n,m,op in md.disasm_lite(read(src,ends[src]-src),src)
                     if m=='call' and op==hex(a)]
            check(calls,hex(src))
            for pc in calls:
                print('from',hex(src),hex(pc),read(pc,5).hex())
    for pc,addr,literal in [(0x5b07c5c,0x93eba4,b'NonceSetDe'),
                            (0x5b07d74,0x7c958c,b'nonce invariant'),
                            (0x5b07d7b,0x6483ff8,None)]:
        code = read(pc,7)
        check(code[:3] in (b'\x48\x8d\x15',b'\x48\x8d\x3d') and
              pc+7+int.from_bytes(code[3:],'little',signed=True)==addr,hex(pc))
        if literal:
            check(read(addr,len(literal))==literal,hex(addr))
            print(hex(pc),code.hex(),hex(addr),literal.decode())
        else:
            path = im.locations()[addr]
            line,col = struct.unpack('<II',read(addr+16,8))
            check(loc[DECODER]=={('l1-shared',addr)} and path.endswith('l1/src/nonce_set.rs')
                  and (line,col)==(141,13),hex(addr))
            print(hex(pc),code.hex(),hex(addr),path,line,col)


if __name__=='__main__':
    main()
