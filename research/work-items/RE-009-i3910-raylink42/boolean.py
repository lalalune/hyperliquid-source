"""Second forecast after the first rejection, still withholding all 22 bodies.

The Bridge2 writer loads a dword. Three callees encode only its low byte
as a MessagePack boolean. Check RE-011-i3917-bridge-state-rmp independently.
"""
import sys
from model import (require, only, destination, roots, sha, struct, check_file, dump)
from exterior import Exterior
from collections42 import tables_used
from geometry42 import stack
from joins42 import check_call, form
from forecast import make


def second(fill):
    initial, proof = make(fill)
    v = Exterior(fill)
    writers = []
    for a,rel,helper in [(0x44d2370,0x3a7,0x44fb6f0),(0x291e600,0x3b0,0x293fa60),
                         (0x5afb950,0x3a4,0x5b6bdb0)]:
        b = v.body(a)
        form(v,a,rel,bytes.fromhex('458b86e4010000488d15'))
        name = destination(b,a,rel+10)
        require(v.read('.rodata',name,3)==b'oaw','field key')
        form(v,a,rel+17,bytes.fromhex('b903000000'))
        check_call(v,a,a+rel+25,helper)
        # mov ebp,r8d ; or bpl,0xc2 ; movzx edi,bpl ; call ; byte store
        form(v,helper,0xe,bytes.fromhex('4489c5'))
        form(v,helper,0x4a,bytes.fromhex('4080cdc2400fb6fde8'))
        form(v,helper,0x64,bytes.fromhex('42880421'))
        writers.append(dict(caller=hex(a),load=hex(a+rel),name=hex(name),callee=hex(helper)))
    candidates = {hex(a):sorted(t for t in tables_used(v,a)
                                 if v.tables[t][:3]==(1,1,0)) for a in (0x44e6290,0x44e66c0)}
    table = only(set.intersection(*(set(c) for c in candidates.values())), 'shared raw flag')
    refs = proof['joins']['additional']
    flags = [int(refs[a][k]['address'],16) for a,k in [('0x3d24e80','0x10f'),
             ('0x3d25f00','0x73'), ('0x43037c0','0x107')]]
    require(all(v.tables[flag]==v.tables[table] for flag in flags), 'flag payload and both methods')
    a = 0x44e7090
    m = roots()[a]
    rel = only((k for off,k in stack(bytes.fromhex(m['body'])) if off==484), 'oaw receiver')
    row = only((row for row in proof['windows'] if int(row['start'],16)==a),'Bridge2')
    f = only((f for f in row['fields'] if f['offset']==rel),'oaw field')
    require(f['kind']==2 and f['addend']==-4 and v.tables[int(f['operand'],16)][:2]==(4,4),
            'previous dword hypothesis')
    new = bytearray(initial)
    struct.pack_into('<i',new,row['offset']+rel,table-a-rel-4)
    item = dict(initial=sha(initial),source=hex(a),offset=hex(rel),first=f['operand'],
                writers=writers,one_byte={k:list(map(hex,ts)) for k,ts in candidates.items()},
                independent_flags=list(map(hex,flags)),selected=hex(table),
                descriptor=list(map(hex,v.tables[table])),sha256=sha(new))
    return bytes(new),item


def refine(save=False):
    b,controls = second(0)
    require((b,controls)==second(0xcc),'second forecast differs')
    check_file('placed.bin',b,save)
    check_file('boolean.json',dump(controls),save)
    print('joint 00 / cc forecasts',len(b),sha(b))
    print('Bridge2',controls['offset'],'dword',controls['first'],'boolean',controls['selected'])
    return b,controls


if __name__=='__main__':
    refine('--save' in sys.argv)
