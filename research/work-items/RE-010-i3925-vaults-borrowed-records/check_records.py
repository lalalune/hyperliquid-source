"""RE-010 #3925. Place three borrowed user-state record writers."""
import runpy
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
parent = runpy.run_path(str(HERE.parent/'RE-010-i3925-vaults-borrowed-parents/check.py'))
v, REGIONS = parent['v'], parent['REGIONS']

# Borrowed record, incoming collector, time witness, tuple, JSON ownership, owned record, float witness.
STATES = [
    (0x28baef0,0x2229d90,0x2401610,0x2294e00,0x28ba5b0,0x28baab0,0x293d5d0),
    (0x44a7470,0x41763b0,0x38dc2c0,0x41d27b0,0x44a6f30,0x44a7740,0x38dc2c0),
    (0x4d7f3b0,0x52a4200,0x4d6eb40,0x5320570,0x4d7f170,0x4d7f960,0x4e0dab0),
]


def predict_record(data, fdes, region, slots, helpers):
    a,caller,clock,pair,ownership,owned,fp = region
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    cs.detail = True

    def size(p):
        return fdes[p]['end']-p

    def decode(p):
        assert p not in {row[0] for row in STATES+REGIONS}
        return cs.disasm(v.va_bytes(data,p,size(p)),p)

    def calls(p):
        return [(i.address,i.operands[0].imm) for i in decode(p)
                if i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM]

    def unique(p,sizes):
        d, = {d for _,d in calls(p) if size(d) in sizes}
        return d

    def refs(p):
        return [(i.address,i.address+i.size+i.disp) for i in decode(p)
                if i.mnemonic=='lea' and 'rip' in i.op_str]

    site, = [s for s,d in calls(caller) if d==a]
    time = unique(clock,(172,337))
    string = unique(clock,(1184,1270,1201))
    map_len,array_len = [d for _,d in calls(clock)[:2]]
    assert map_len!=array_len and size(map_len)==size(array_len) in (713,735)
    assert size(pair)==316 and len(calls(pair))==3
    arr,uint,sint = [d for _,d in calls(pair)]
    assert arr==array_len and size(uint) in (658,626,405) and size(sint) in (2233,2216,2193)
    assert unique(fp,(1184,1270,1201))==string
    floating = unique(fp,(417,486))
    roles = dict(write_map_len=map_len,write_array_len=array_len,write_str=string,
                 write_time=time,collect_str=time,write_uint=uint,write_sint=sint,
                 write_f64=floating,serialize_f64=floating)
    literals = {}
    for source,keys in [(ownership,['f','b']),(owned,['n','v','l']+(['Time'] if size(time)==172 else []))]:
        for k in keys:
            d, = {q for _,q in refs(source) if v.va_bytes(data,q,len(k))==k.encode()}
            literals[k] = d
    delta = len('oownership') if size(a)==707 else 1
    literals['o'] = literals['n']-delta
    assert v.va_bytes(data,literals['o'],delta)==(b'oownership' if delta>1 else b'o')
    dests = []
    for r in slots:
        if r['kind']==2:
            dests.append(literals[bytes.fromhex(r['rodata_bytes']).decode()])
        else:
            d, = [d for name,d in roles.items() if name in r['symbol']]
            dests.append(d)
    return dict(caller=caller,site=site,clock=clock,clock_calls=calls(clock),pair=pair,
                pair_calls=calls(pair),fp=fp,fp_calls=calls(fp),ownership=ownership,
                ownership_refs=refs(ownership),owned=owned,owned_refs=refs(owned),
                literals=literals,destinations=dests)


if __name__ == '__main__':
    parent['compare'](HERE, STATES, 'UserState$GT$9serialize', predict_record, 2029)
