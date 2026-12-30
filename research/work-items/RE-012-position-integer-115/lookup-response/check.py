"""Recheck the historical snapshot and independently vary the address reader."""
from pathlib import Path
from struct import pack,pack_into
from hashlib import sha256
from collections import Counter
from contextlib import redirect_stdout
import io,json,runpy,sys
here=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
prior=here.parent/'snapshot-response'
with redirect_stdout(io.StringIO()) as replay:
    fixture=runpy.run_path(str(prior/'check.py'))
from check import src,records,elf,compare,bits,digest,unit
old='64e3e0891f20e5787826fa1b115821f40bb41775ef6f8825a8632ea6720457fc'
new=sha256((src/'snapshot_response.rs').read_bytes()).hexdigest()
historical=(prior/'offline.log').read_text(encoding="utf-8")
assert historical.count(old)==1 and historical.replace(old,new)==replay.getvalue()
print('historical snapshot replay, only input hash changed',old,new)
print(replay.getvalue().splitlines()[:5])
print(*replay.getvalue().splitlines()[-10:],sep='\n')
ranges=[(0x4716be0,0x4716cb6),(0x47171f0,0x47172bd),
        (0x3ee6740,0x3ee687c),(0x3ee6af0,0x3ee6c1c),
        (0x44e9f40,0x44e9f8d),(0x446bdd0,0x446bf59)]
records(ranges+[(0x2b91f90,0x2b92582)],[(0x64e5078,0x446bdd0),(0x64e6d20,0x3beb980)],
        ranges+[(0x2b91ff5,0x2b92084),(0x2b9233d,0x2b92380),(0x2b9242c,0x2b9244a)])
for a,b in ranges:
    print(json.dumps(dict(va=hex(a),size=b-a,target=digest,body=sha256(elf[a-4096:b-4096]).hexdigest())))
inputs,outputs=[],[]
counts=Counter()
special=elf[0x454410:0x454420]+elf[0x450a00:0x450a04]
def case(line,expected,j):
    # Distinct two-row snapshot, wrapped ring or leaf. The decoy differs
    # only in the last byte and has a different seed and reserve.
    tree=j%2
    mode=(j//2)%13
    address=special if mode==1 else bytes(range(20))
    decoy=address[:-1]+bytes([address[-1]^1])
    seed=2**63-1 if mode==7 else 123456789
    cap=0 if mode==4 else 2+j%6
    r0=pack('<QII8xq40x',20000,0,9,(2**63-1 if mode==12 else 7))
    r1=pack('<QII8xq40x',20001,0,3,-2)
    leaf=bytearray(808)
    for i,row in enumerate([r0,r1]):
        leaf[i*64:i*64+64]=row[8:]
        leaf[712+i*8:720+i*8]=row[:8]
    pack_into('<H',leaf,802,2)
    header=[1<<63,8192,0,2] if tree else [2,4096,3,2]
    if mode==11:header[1 if tree else 0]=0xdead
    def entry(key,value):return pack('<4Q40xq48x20s4x',*header,value,key)
    def held(key,value):return pack('<72xQ8x20s4x',value,key)
    accounts=entry(address,seed)
    reserves=held(address,654321)
    if mode==2:accounts=entry(decoy,22)
    if mode==3:reserves=held(decoy,12)
    if mode==5:accounts=b''
    if mode==6:reserves=b''
    if mode>=8:
        accounts=entry(decoy,22)+accounts
        reserves=held(decoy,12)+reserves
    data=line.split()
    blobs=[address,accounts,reserves,r1+r0,leaf]
    data[10:11]=[str(cap),*[b.hex() or '00' for b in blobs]]
    inputs.append(' '.join(data)+'\n')
    called,answer=expected.split(' ',1)
    prefix=''
    if called=='1':
        prefix='Account '
        if mode in (4,11,12):
            answer={4:"Lookup(Division)",11:"Lookup(Image)",12:"Lookup(Product)"}[mode]
        else:
            if mode==7:prefix+='Lookup(Value) '
            if mode!=1:prefix+='Reserve '
            if answer.startswith('['):
                q=min(2**63-1,seed+2800000)-1200000
                q-=2800000//cap+1200000//min(3,cap)
                if mode not in (1,3,6):q-=654321
                if mode in (2,5):q=0
                lanes,tail=answer.split(']',1)
                answer=lanes.rsplit(', ',1)[0]+', '+str(bits(q/unit))+']'+tail
    counts[prefix+(answer.split('(')[0] if not answer.startswith('[') else 'ok')]+=1
    outputs.append(prefix+answer)
for j,(line,expected) in enumerate(zip(fixture['inputs'],fixture['outputs'],strict=True)):
    case(line,expected,j)
print(json.dumps(counts))
print(outputs[0])
deps=fixture['deps']
deps.update(snapshot_response=src/'snapshot_response.rs',quantity_source=Path('src/node115-quantity-source/lib.rs'),reserve_fold=src/'reserve_fold.rs')
compare(here,src/'lookup_response.rs',deps,inputs,outputs,[
 ('128..148','124..144'),('88..108','84..104'),('word(r, 72)','word(r, 64)'),
 ('a.words[9]','a.words[8]'),('owner.cap','1'),('context.direct, &mut report','context.groups[1], &mut report'),
 ('report(Event::Account);',''),('account_word,','account_word: account.words[9] as i64,')])
