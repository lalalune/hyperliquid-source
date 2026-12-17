"""Replay the resolved-account oracle and vary R8, address hit and miss."""
from pathlib import Path
from contextlib import redirect_stdout
from hashlib import sha256
import io,sys,runpy,json
sys.dont_write_bytecode=True
here=Path(__file__).resolve().parent
with redirect_stdout(io.StringIO()) as log:
    prior=runpy.run_path(str(here.parent/'snapshot-response/check.py'))
print(*log.getvalue().splitlines()[:5],sep='\n')
print(*log.getvalue().splitlines()[-10:],sep='\n')
verify=runpy.run_path(str(here.parent/'group-writeback/check.py'))['verify']
from check import src,elf,records,bits,unit
ext=[(0x297bb50,0x297bcaf),(0x2b91f90,0x2b92582),(0x4716be0,0x4716cb6),(0x44e9f40,0x44e9f8d)]
records(ext,[(0x64e5078,0x446bdd0),(0x64e6d20,0x3beb980)],
    [(0x297bb9e,0x297bbff),(0x2b91f90,0x2b92084),(0x2b9251b,0x2b92567),*ext[2:]])
for a,b in ext:print(hex(a),hex(b),sha256(elf[a-4096:b-4096]).hexdigest())
inputs,answers=[],[]
S=1<<63
for i,(line,out) in enumerate(zip(prior['inputs'],prior['outputs'],strict=True)):
    fields=line.split()
    n=int(fields[3])
    variant=i%9
    grouped=fields[11].startswith('00')
    # Same snapshot used for both searches on hit. Reconstruct mode four
    # separately using the generated quantities and cap, before reserve.
    v=(int(fields[9])+S)%(2*S)-S
    cost=0
    called,expected=out.split(' ',1)
    if called=='1':
        for j in range(n):
            if (j+variant)%3 or (variant==8 and j==0):continue
            product=0 if (j+variant)%4==0 else (-1800000 if j%2 else 800000)
            v=max(-S,min(S-1,v+product))
            cost+=abs(product)//min(j+1,4)
    for mode in range(3):
        inputs.append(f'{mode} '+line)
        if mode==2:
            answers.append('Account Account Reserve '+str([0]*10)+(' 2000' if grouped else ' 1234')+' 0')
            continue
        ans=expected
        if ans.startswith('['):
            lanes,rest=ans.split(']',1)
            ans=lanes.rsplit(', ',1)[0]+', '+str(bits((max(0,v-cost) if mode==0 else 0)/unit))+']'+rest
        if called=='1':ans='Account Reserve '+ans
        answers.append(('Account ' if mode==0 else '')+ans)
deps=prior['deps']
deps['quantity_source']=Path('src/node115-quantity-source/lib.rs')
for name in ['snapshot_response','reserve_fold','lookup_response','group_cache','cached_response']:
    deps[name]=src/(name+'.rs')
if __name__=='__main__':
    verify(here,src/'initial_account.rs',deps,inputs,answers,[
        ('128..148','124..144'),('8 * i..8 * i + 8','8 * (i%9)..8 * (i%9) + 8'),
        ('8, 0, 0, 0],','8, 0, 0, 1],'),('report(Event::Account);',''),
        ('supplied.unwrap_or_else','supplied.filter(|_|false).unwrap_or_else')])
