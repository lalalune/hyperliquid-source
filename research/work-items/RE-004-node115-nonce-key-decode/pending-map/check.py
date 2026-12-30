from pathlib import Path
import capstone, hashlib, json, subprocess, sys

elf = Path(sys.argv[1]).read_bytes()
print(capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
code = {}
for line in Path('work/map-fdes').read_text(encoding="utf-8").splitlines():
    print(line)
    a,b = [int(v,16) for v in line.split('pc=')[1].split('..')]
    raw = elf[a-4096:b-4096]
    print(hex(a),len(raw),hashlib.sha256(raw).hexdigest())
    for i in md.disasm(raw,a):
        code[i.address] = i
        if any(lo<=i.address<hi for lo,hi in [
            (0x1ed186c,0x1ed1884),(0x1ed2e77,0x1ed2e94),
            (0x1e33d52,0x1e33dd0),(0x2b4e8c1,0x2b4ea76),
            (0x26f46f5,0x26f4732),(0x26f4912,0x26f49b0)]) or (
            a==0x1dd1000 and i.mnemonic in ('call','cmp','dec','je','jne','test')):
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())
    assert i.address+i.size==b
for pc,callee in [(0x1ed1877,0x1e33cd0),(0x1ed2e87,0x1e33cd0),(0x1e33d95,0x2b4e850),
                  (0x2b4e8f6,0x1dd1000),(0x1dd1169,0x1e3e180),(0x1dd1300,0x1e3c060),
                  (0x1dd11e7,0x1d77cf0),(0x2b4e9bc,0x26f4630)]:
    assert (code[pc].mnemonic,code[pc].op_str)==('call',hex(callee))
assert code[0x26f4725].op_str=='edi, 0xffff'
assert code[0x26f472d].op_str=='0x26f4955'
assert code[0x26f4995].op_str=='ecx, 1'
assert code[0x2b4e9e6].op_str=='0x2b4e8f0'
message=code[0x2b4ea20].bytes[2:7]+code[0x2b4ea12].bytes[2:]
assert message==b'duplicate key'
print(message)
# The two SIMD loads cover entry bytes [32,48) and [48,52).
offsets=[int(code[pc].op_str.split('+ ')[-1][:-1],16) for pc in (0x26f46fe,0x26f470f)]
assert offsets==[32,48]
width=offsets[1]-offsets[0]+4
zero=bytes(width)
nonce='[["'+zero.hex()+'",[7,9]]]'
entry='["'+zero.hex()+'","x"]'
values='['+entry+','+entry+']'
def row(key,v):
    return '["'+key+'",'+v+']'

queries=[]
expected=[]
def cases(pending, calls, outcome, depth=6):
    for text in ('[0,0,0,'+nonce+','+pending+']',
                 '{"user_to_pending_agent_removals":'+pending+',"user_to_main_agent":0,"agent_to_user":0,"address_to_nonce_set":'+nonce+'}'):
        queries.append(f'{depth} {text}!\n')
        result=outcome if outcome.startswith('Pending') else f'{len(text)} [7, 9]'+outcome
        expected.append(f'{calls} {result}')

mutants=[0,0,0]
for j in range(width):
    for byte in range(256):
        key=bytearray(zero)
        key[j]=byte
        p='['+row(key.hex(),'[]')+','+row('0x'+zero.hex(),values)+']'
        equal=key[:16]==zero[:16] and key[16:]==zero[16:]
        cases(p,2,'Pending(DuplicateUser)' if equal else f' {byte}:0 0:1')
        mutants[0]+=2*(equal != (key[:16]==zero[:16]))
        mutants[1]+=2*(equal != (key[16:]==zero[16:]))
        mutants[2]+=2*equal
for v,err in [('0','Open(ExpectedOpen)'),('[[]]','Missing(0)'),('[[0]]','Key(ExpectedQuote)')]:
    cases('['+row(zero.hex(),'[]')+','+row(zero.hex(),v)+']',0,f'Pending({err})')
for d in range(2,256):
    # Nonce tuple precedes pending in the positional probe. Keep depth
    # high enough for its own array, pair and value list.
    if d>=5:
        cases('['+row(zero.hex(),values)+']',0 if d==5 else 2,
              'Pending(Open(DepthOne))' if d==5 else ' 0:1',d)
data=''.join(queries).encode()
out=subprocess.check_output(['work/map-probe'],input=data)
got=out.decode().splitlines()
assert len(got)==len(expected)
for i,(a,b) in enumerate(zip(expected,got)):
    assert a==b,(i,a,b)
assert all(mutants)
print(json.dumps(dict(cases=len(got),differences=0,controls=mutants,
                      inputs=hashlib.sha256(data).hexdigest(),outputs=hashlib.sha256(out).hexdigest())))
