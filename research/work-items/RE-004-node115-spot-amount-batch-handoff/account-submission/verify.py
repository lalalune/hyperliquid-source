import collections, hashlib, runpy, struct, subprocess, sys
from pathlib import Path

base=runpy.run_path(str(Path(__file__).resolve().parents[1]/'side-two-deadline/verify.py'))
ops,ref,prior,Q,M=[base[k] for k in ('ops','ref','prior','Q','M')]
for pc in [0x2d36879,0x2d370ad,0x2d370ba,0x2d37127,0x2d2e184,0x2d2e398,0x2d2e3b2,0x2d2e3ba]:
    op=next(ref['md'].disasm(ref['elf'][pc-4096:pc-4081],pc))
    print(hex(pc),op.bytes.hex(),op.mnemonic,op.op_str)
    if pc in (0x2d36879,0x2d370ad,0x2d370ba,0x2d37127,0x2d2e184):
        assert op.disp=={0x2d36879:128,0x2d370ad:616,0x2d370ba:632,0x2d37127:528,0x2d2e184:88}[pc]
    else:
        assert op.operands[0].imm=={0x2d2e398:0x24b96e0,0x2d2e3b2:0x2dba200,0x2d2e3ba:0x2423d30}[pc]

assert int.from_bytes(ref["elf"][0x24b9825-4096:0x24b9829-4096],"little")==20
assert 0x24b9834+int.from_bytes(ref["elf"][0x24b9830-4096:0x24b9834-4096],"little")==0x64dfb50
lines=iter(base['raw'].splitlines())
raw=bytearray()
expected=bytearray()
stats=collections.Counter()
controls=collections.defaultdict(list)
for group in range(32):
    seq=int(next(lines))
    raw.extend(f'{seq}\n'.encode())
    accounts={}
    heap=[]
    for step in range(96):
        row=list(map(int,next(lines).split()))
        # One clock for the batch forces ties across accounts.
        if not step:
            words=row[15:]
        row[15:]=words
        date,sec,ns=words
        y=struct.unpack('<i',struct.pack('<I',date))[0]>>13
        ordinal=(date>>4)&511
        j=95-step if group%8<4 else step%5 if group%8<6 else int(step>76)
        account=bytes([group]*19+[j])
        raw.extend((' '.join(map(str,row+list(account)))+'\n').encode())
        key=seq
        status=ref['oracle'](row[:15])
        if status!='skip':
            seq=min(M,seq+1)
        expected.extend(Q(seq))
        if status in ('skip','PairIndex'):
            expected.append(0 if status=='skip' else 2)
            stats[status]+=1
        else:
            stats['success']+=1
            due=base['deadline'](y,ordinal,sec,ns)
            stamp=prior['stamp'](*words)
            value=Q(*row[1:6],stamp,0,0,1)+due+account
            store=accounts.setdefault(account,{})
            stats['overwrite']+=key in store
            store[key]=value
            present,price,a,b,c,interval=map(int,status.split())
            slot=bytearray([165]*712)
            slot[:24]=Q(4,present,price)
            slot[56]=2
            slot[64:104]=Q(a,b,c,interval,stamp)
            slot[104:127]=account+bytes(3)
            slot[128:136]=Q(1<<63)
            slot[152:192]=Q(key)+struct.pack('<III',*words)+account
            expected.extend(bytes([1])+Q(key)+slot)
            item=Q(key)+due+account
            i=len(heap)
            heap.append(item)
            # Equal deadlines reduce ordering to memcmp then unsigned sequence.
            while i:
                parent=(i-1)//2
                old=heap[parent]
                if (old[20:],int.from_bytes(old[:8],'little'))<=(account,key):
                    break
                heap[i]=old
                i=parent
            if i!=len(heap)-1:
                controls['append_without_sift'].append((len(expected)+2+i*40,heap[i]))
            heap[i]=item
        expected.extend([len(heap)]*2)
        expected.extend(b''.join(heap))
    stats['outer_tree']+=len(accounts)>64
    if len(accounts)>1 and seq==M:
        controls['collapse_accounts'].append((len(expected)+1,b'\1'))
    expected.extend([int(len(accounts)>64),len(accounts)])
    for account,store in sorted(accounts.items()):
        stats['inner_tree']+=len(store)>64
        expected.extend(account+bytes([int(len(store)>64),len(store)]))
        for key,value in sorted(store.items()):
            expected.extend(Q(key)+value)
got=subprocess.check_output([sys.argv[4]],input=raw)
assert got==expected,next((i,x,y) for i,(x,y) in enumerate(zip(got,expected)) if x!=y)
print('matched ledger',32*96,dict(stats),len(got),hashlib.sha256(raw).hexdigest(),hashlib.sha256(got).hexdigest())
for name,changes in controls.items():
    assert changes and all(got[i:i+len(x)]!=x for i,x in changes)
    print('rejected',name,len(changes))
