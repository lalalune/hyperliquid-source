"""Static paired checkpoint references on node #115. No candidate masking."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'unwind-ownership'))
from routes import analyze, body, check, cs, hashlib, load_image, match_source, SHA256

md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True

def operand(i):
    if 'rip' in i.op_str:
        return i.disp_offset, i.address+i.size+i.disp
    if (i.mnemonic == 'call' or i.mnemonic.startswith('j')) and i.imm_size == 4:
        return i.imm_offset, i.operands[0].imm
    raise ValueError(hex(i.address))

def pair(left,right,x,y):
    check(len(x)==len(y),'extent')
    pairs = []
    for i,j in zip(md.disasm(x,left),md.disasm(y,right),strict=True):
        check(i.address-left == j.address-right and i.size == j.size,'alignment')
        if i.bytes == j.bytes:
            continue
        o,u = operand(i)
        p,v = operand(j)
        check(o==p and i.bytes[:o]==j.bytes[:p] and i.bytes[o+4:]==j.bytes[p+4:], 'opcode')
        pairs.append((i.address,j.address,u,v,i.bytes.hex(),j.bytes.hex()))
    check(i.address+i.size == left+len(x),'decode')
    return pairs


def main():
    im = load_image()
    print('RE-009 #115 Linux x86-64', SHA256, 'Capstone', cs.__version__,sys.version.split()[0])
    a,b = 0x25d3f20,0x59ffa30
    ra,ia = analyze(im,a,0x47b0fc)
    rb,ib = analyze(im,b,0x6f9a6c)
    def relative(routes,base):
        return {site-base:(pad-base if pad else 0,action) for site,(pad,action) in routes.items()}
    check(relative(ra,a)==relative(rb,b),'unwind')
    def table(va):
        start = im.offset(va)
        return im.blob[start:start+7+188]
    check(table(0x228560)==table(0x3e3190),'table')
    print('call rows 32, calls',len(ra),'identical header and table bytes',len(table(0x228560)))
    rel = im.relative()
    def compare(u,v):
        x,y = body(im,u),body(im,v)
        edges = pair(u,v,x,y)
        print('pair %x %x length %d raw differences %d fields %d'%(u,v,len(x),
              sum(c!=d for c,d in zip(x,y)),len(edges)))
        print(hashlib.sha256(x).hexdigest(), hashlib.sha256(y).hexdigest())
        for left,right,l,r,h,k in edges:
            print('%x %x %s %s -> %x %x'%(left,right,h,k,l,r),
                  'shared' if l==r else 'distinct')
        return {(l,r) for _,_,l,r,_,_ in edges if l!=r}
    first = compare(a,b)
    locations = {(0x6432db8,0x64b7e78):('db/src/db_home.rs',21,24),
                 (0x64304c0,0x64a3eb8):('library/alloc/src/collections/btree/map.rs',306,46)}
    for (u,v),expected in locations.items():
        check(im.location(u,rel)==im.location(v,rel)==expected,'location')
        print(hex(u),hex(v),expected)
    helpers = first - locations.keys()
    check(len(helpers)==14 and len(first)==16,'first layer')
    frontier=set()
    for u,v in sorted(helpers):
        frontier.update(compare(u,v))
    print('distinct second layer outside first',len(frontier-first))
    u,v=0x29e1900,0x4e4e1f0
    for left,right in sorted(frontier-first):
        if left in im.fde_ends:
            frontier.update(compare(left,right))
    check((u,v) in frontier,'counterexample')
    print('unequal child extents',hex(u),len(body(im,u)),hex(v),len(body(im,v)))
    match_source(im,[0x25f8fd0,0x5a3ce60,0x25fa380,0x5a51480,0x2472d50,0x524ebc0])
    for site in (0x25d43c6,0x25d4428,0x25d44b3,0x25d4bef,0x25d4c7b):
        pad,action = ra[site]
        check((pad-a,action)==relative(rb,b)[site-a] and pad,'landing')
        print('unwind %x %x -> %x %x action %d'%(site,site-a+b,pad,pad-a+b,action))
    for site,target,other in [(0x25d4c5c,0x25f8fd0,0x5a3ce60),
                              (0x25d4c69,0x25fa380,0x5a51480),
                              (0x25d4c7b,0x2472d50,0x524ebc0)]:
        def binds(code):
            edges = pair(a,b,code,body(im,b))
            return [(l,r) for pc,_,l,r,_,_ in edges if pc == site] == [(target,other)]
        check(binds(body(im,a)), 'cleanup pair')
        # A displacement still decodes when redirected. Require the actual pair.
        x=bytearray(body(im,a))
        x[site-a+1]^=1
        check(not binds(x), 'redirect survived')
        print(hex(site),'rel32 mutation rejected')
        x[site-a] = 0xe9
        try:
            pair(a,b,x,body(im,b))
        except ValueError as err:
            check(str(err)=='opcode','wrong failure')
        else:
            raise ValueError('jump accepted')
        print(hex(site),'call to jump rejected')
    print('PASS')

if __name__ == '__main__':
    main()
