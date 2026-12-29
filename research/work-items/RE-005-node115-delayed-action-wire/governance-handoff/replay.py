"""Compose native #115 governance fixtures into the inline delayed writer."""
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'inline-writer-errors'))
import probe as p

print('target',p.delayed.TARGET,'pool',hex(p.s.STR))
for va in (p.entry,p.child,0x2407d40,0x24119f0,p.ws,p.uint):
    p.describe(va)
for va,n in [(0x2755d50,21),(0x2755f83,16),(0x2bccb4e,14),(0x2bcbfa0,14)]:
    print('code',hex(va),p.code(va,n).hex())

source = here.parents[1]/'RE-005-node115-action-named-wire/governance-dispatch/target.log'
count = 0
for line in source.read_text(encoding="utf-8").splitlines():
    if not line.startswith('wire '):
        continue
    _,mode,raw,inner,base,data = line.split()
    action = bytearray.fromhex(raw)
    pool = bytes.fromhex(data) if data!='-' else b''
    if action[0]==0xb7:
        for i in (16,40):
            offset = int.from_bytes(action[i:i+8],'little')-int(base,16)
            assert 0 <= offset <= len(pool)
            action[i:i+8] = (p.s.STR+offset).to_bytes(8,'little')
    for human in (0,1):
        flags = ((count//2)%8)*4+human*2+int(mode)
        record = p.make_record(flags,action)
        wire,status,trace = p.run(record,flags,strings=pool,nested=True)
        body = bytes.fromhex(inner)[3:]
        assert status[:8] == (2**63+4).to_bytes(8,'little') and wire.count(body)==1
        start = wire.index(body)
        print('wire',flags,record.hex(),data,wire.hex())
        for j,(va,target,n,arg) in enumerate(trace,1):
            if not start <= n < start+len(body):
                continue
            prefix,error,calls = p.run(record,flags,j,pool,True)
            assert prefix==wire[:n] and error==p.error and calls==trace[:j]
            print('stop',hex(va),n,arg,error.hex())
    count += 1
assert count==32
