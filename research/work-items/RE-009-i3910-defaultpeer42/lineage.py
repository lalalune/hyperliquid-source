"""Check both one-CGU relocation lists, including the historical symbol names."""
from predict import *


def function(obj,index):
    names,=[names for names,k,off,size in obj.functions()
            if k==index and off==0 and size==len(obj.section(index))]
    name,=names
    return name


def lineage(s,orig,o,m,plan,previous):
    vendor=Path('src/node115-db/vendor/revm-bytecode-41.0.0/src/bytecode/mod.rs')
    check(sha(vendor.read_bytes())=='cefca6749ed39bc9f4925b46e17621f7c6697a7e1aacfc22043fd4717c27409e',
          'licensed source')
    check(all(r['label'].endswith(function(orig,3)) for r in previous),'legacy symbol')
    pairs=[]
    for a,b in [(3,5),(8,10),(18,18)]:
        first,second=function(orig,a),function(o,b)
        check(first.rsplit('17h',1)[0]==second.rsplit('17h',1)[0],'Rust item')
        pairs.append([first,second,len(orig.section(a)),len(o.section(b))])
    earlier,later=orig.relocations(3),o.relocations(5)
    check(earlier.keys()==later.keys(),'matching fields')
    roles={}
    for off,(kind,sym,addend)in earlier.items():
        alt,sid,rel=later[off]
        name,_,i,value,_=orig.syms[sym]
        name2,_,j,value2,_=o.syms[sid]
        check((kind,addend,value)==(alt,rel,value2) and not value,'RELA shape')
        if i:
            check(j==(10 if i==8 else i),'role section')
            check((orig.section(i)==o.section(j))==(off!=517),'cleanup is the only different direct operand')
            roles[off]=(i,j)
        else:
            check(not j and orig.text(name)==o.text(name2),'import')
            roles[off]=o.text(name2)
    parts=ingredients(s,orig,o,m)
    result={}
    for p in TARGETS:
        symbols,info=bind(s,o,p,parts)
        symbols[8]=symbols[10]
        raw=bytearray(orig.section(3))
        for off,(kind,sym,addend)in earlier.items():
            name,_,section,value,_=orig.syms[sym]
            key=section or one((k for k in symbols if isinstance(k,str)and orig.text(name).endswith(k)),'import')
            raw[off:off+4]=pack('<i',symbols[key]+value+addend-p-off)
        check(raw.hex()==plan['records'][hex(p)]['body']['body'],'legacy proposal')
        result[hex(p)]=sha(raw)
    return dict(symbols=pairs,roles=roles,proposals=result)


if __name__=='__main__':
    a,b,c=sources()
    print(canon(lineage(hidden(0xcc,b),a,b,c,json.loads((HERE/'forecast.json').read_bytes()),
                        json.loads((HERE/'previous.json').read_bytes()))).decode(),end='')
