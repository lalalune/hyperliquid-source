import sys,json,hashlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'timeout-size'))
from trace import v,inspect,ops,digest
source=hashlib.sha256(Path('src/node115-certificate-caller/src/timeout_lane.rs').read_bytes()).hexdigest()
for va in [0x564b510,0x564c120,0x564c4b0,0x5942cc0,0x57e8bd0,0x57e8d40,0x5823db0,0x5967d90]:
    inspect(va, [0x58221e0]+[0x5822910]*4 if va==0x5967d90 else None)
    print(json.dumps(dict(target=digest,va=hex(va),size=v.fde(va)[1]-va,source=source,scope='single lane ordinary path',compiled=None)))
for pc,expected in {
    0x564c1a0:'call 0x5942cc0',0x564c520:'call 0x5942cc0',
    0x5942cdc:'mov rbp, qword ptr [rcx]',
    0x5942cef:'mov rbx, qword ptr [rcx + 0x88]',
    0x5942d0d:'add r15, 8',
    0x5942d19:'mov qword ptr [rax + 0x10], rbx',
    0x5942d1d:'mov qword ptr [rax + 0x18], rbp',
    0x5942d26:'movups xmmword ptr [rax + 0x20], xmm0',
    0x5942d2f:'mov dword ptr [r14 + 0x30], eax',
    0x5942d38:'mov qword ptr [rsp + 0x10], 2',
    0x5942d58:'mov eax, 0x2e',0x5942d5d:'mov ecx, 9',
    0x5942d62:'cmovne ecx, eax',0x5942d6a:'mov byte ptr [rbx], cl',
    0x57e8cc4:'call 0x57e8d40',0x57e8da3:'call 0x5823db0',
    0x5823fe6:'mov byte ptr [rax + rcx], 2',0x5823fff:'call 0x5967d90',
    0x5967da2:'add rsi, 0x20',0x5967dbc:'mov rdx, qword ptr [r15]',
    0x5967dd4:'mov rdx, qword ptr [r15 + 8]',
    0x5967ded:'mov rdx, qword ptr [r15 + 0x10]',
    0x5967e06:'mov rdx, qword ptr [r15 + 0x18]',
}.items():
    i=ops[pc]
    assert i.mnemonic+' '+i.op_str==expected,(hex(pc),i.op_str)
for pc,slot in [(0x5942d50,0x64e64b8),(0x57e8cd6,0x64e0ad8),(0x5823ef0,0x935c58)]:
    i=ops[pc]
    assert pc+i.size+i.disp==slot
entry=v.read(0x935c60,4)
assert 0x935c58+int.from_bytes(entry,'little',signed=True)==0x5823fdb
assert v.read(0x936313,29)==b'Hyperliquid Consensus Payload'
print('0x935c60',entry.hex(),'0x936313',v.read(0x936313,29).hex())
