from pathlib import Path
import sys,struct,hashlib,json
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'timeout-size'))
from trace import inspect,ops,v,digest

bodies={
    0x5a8d7c0:(160,'f5400610f62f2ce480b0b54ef8a6e6c7cfb2e878c4dbcfe2eb5d910d0eed543b'),
    0x5a4fc50:(443,'9b9fef29e823a45b716e6b8e564c41a18345803abf6596c891999a83e2e32170'),
    0x5a59df0:(283,'31789302ff98ade6fb0402f713e0e4505eaa18d749f8396a77ba8b9d9f3cbd43'),
    0x5a4c3b0:(272,'6e565321fca808504e9f0453e6b68619fd5c0d6f26a415c266494055caebe828'),
}
_,offset,size=v.sections['.rela.dyn']
slots={at:dest for at,kind,dest in struct.iter_unpack('<QQq',v.b[offset:offset+size])
       if kind==8 and at in (0x64e4f98,0x64df4a0)}
assert slots=={0x64e4f98:0x5a8d7c0,0x64df4a0:0x635de30}
print(slots)
assert v.fde(0x5b2b57e)==(0x5b2b500,0x5b2b5df)
edge=v.read(0x5b2b57e,6)
print('0x5b2b57e',edge.hex())
assert edge[:2]==b'\xff\x15' and 0x5b2b584+struct.unpack('<i',edge[2:])[0]==0x64e4f98
for start,(length,sha) in bodies.items():
    inspect(start,None)
    assert v.fde(start)==(start,start+length)
    assert hashlib.sha256(v.read(start,length)).hexdigest()==sha
for pc in [0x5a8d7da,0x5a8d813,0x5a4fd19,0x5a59e15,0x5a59e9e,0x5a4c415,0x5a4c493]:
    assert ops[pc].mnemonic in ('call','jmp') and pc+6+ops[pc].disp==0x64df4a0
for pc,dest in [(0x5a8d7e4,0x5a4fc50),(0x5a8d7f0,0x5a59df0),(0x5a59e1f,0x5a4fc50),
                (0x5a4fcc2,0x5a4c3b0),(0x5a4c476,0x524e570),
                *[(a,0x51dda90) for a in [0x5a4c446,0x5a4fd96,0x5a4fdd6,0x5a59ed6]]]:
    assert ops[pc].operands[0].imm==dest and v.fde(dest)[0]==dest
print(json.dumps({'target':digest,'verified_existing_fdes':bodies}))
