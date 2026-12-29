"""Static pool placement. Run from the repository root."""
import json, runpy, struct, subprocess, sys
from pathlib import Path
from types import SimpleNamespace

p = Path(__file__).resolve().parent
reg = p.parents[1]/'RE-012-node115-ip-prune/registry-release'
r = SimpleNamespace(**runpy.run_path(str(reg/'replay.py')))
pc = 0x47710e0
image, rel, sha = r.data, r.rel, r.sha
target = r.body(pc)
assert len(target)==1402
src = Path('src/node115-listener-prefix/pool.rs')
profile = p.parent/'compute-factory/profile.rs'
# Use one allocator in the combined crate.
source = (reg/'ring.rs').read_text(encoding="utf-8")+'\n'+profile.read_text(encoding="utf-8").split(';\n',1)[1]+'\n'+src.read_text(encoding="utf-8").replace('//!','//')
cases = []
for site,expected in [(0x2afa20d,('consensus_rpc',32,4)),(0x5a5e38b,('gossip_rpc',16,2)),
                      (0x5a5e3af,('gossip_rpc_reserved_parent',2,2))]:
    code = image[site-4096:site-4096+29]
    assert code[:3]==b'\x48\x8d\x0d' and code[7]==190 and code[12]==186
    assert code[17:19]==b'\x41\xb8' and code[23:25]==b'\xff\x15'
    def word(i):
        return struct.unpack_from('<i',code,i)[0]
    addr = site+7+word(3)
    assert site+29+word(25)==0x64e7520 and rel[0x64e7520]==pc
    case = image[addr:addr+word(19)].decode(),word(8),word(13)
    assert case==expected
    cases.append(case)
    print(hex(site),code.hex(),case)
for directory in sys.argv[1:]:
    out = Path(directory)/'pool'
    out.mkdir(exist_ok=True)
    (out/'projection.rs').write_text(source, encoding="utf-8")
    (out/'callers.rs').write_text('[\n'+''.join(f'("{s}",{a},{b}),\n' for s,a,b in cases)+']\n', encoding="utf-8")
    r.build(directory,out/'projection.rs',80,True)
    subprocess.run(['bash',p/'build.sh',directory],check=True)

# Addresses of the runtime slots and local specializations. The second
# load of the empty table uses the section base with addend +12.
bindings = {
    '_rjem_malloc':0x64df480, 'format_inner':0x64df6e8, 'memcpy':0x64df508,
    'LockId3new':0x64e1078, 'observe':0x64e1020, '_rjem_sdallocx':0x64df4a0,
    'panic_fmt':0x64df6b8, 'handle_alloc_error':0x64df490, 'handle_error':0x64df498,
    '..lock_id..LockId':0x64e1088, 'drop_slow':0x64e21f8, '_Unwind_Resume':0x63f0a50,
    'panic_in_cleanup':0x64df4c0, 'projection..Map$':0x4770730,
    'projection..Guarded$':0x47702e0, 'projection..Observer$':0x4770650,
}
local = {
    0xb4:('Display',0x47735c0),0xc3:('.Lanon',0x43be6f),
    0x187:('.data.rel.ro',0x6496560),0x1b1:('Display',0x476f480),
    0x1c0:('.Lanon',0x438af2),0x203:('.LCPI',0x4592b0),
    0x2a4:('.data.rel.ro',0x64965a8),0x2b3:('.data.rel.ro',0x64965a8),
    0x3c6:('.data.rel.ro',0x6496578),0x44a:('anon.',0x459b18),
    0x459:('Display',0x64df6c8),0x468:('anon.',0x44080e),0x46f:('anon.',0x64c5c68)
}
for dest in (0x47735c0,0x476f480,0x4770650):
    r.known(dest)
for packet in [reg,p.parent/'compute-factory']:
    for row in json.loads((packet/'results.json').read_text(encoding="utf-8"))['records']:
        assert sha(r.body(row['start']))==row['target_body_sha256']
assert rel[0x64e1078]==0x154c700 and rel[0x64e1088]==0x15516f0
assert rel[0x64e1020]==0x1548bb0 and rel[0x64e21f8]==0x5ce88c0
assert rel[0x6496560]==0x432e0f and image[0x432e0f:0x432e0f+29]==b'net_utils/src/ip_semaphore.rs'
assert image[0x6496568-8192:0x6496578-8192]==struct.pack('<QII',29,28,35)
assert rel[0x64965a8]==0x450150 and image[0x450150:0x450160]==bytes([255])*16
assert [rel[0x6496578+i] for i in (0,24,32,40)]==[0x4770550,0x476fee0,0x4771660,0x4771660]
print(next(line for line in subprocess.check_output(['readelf','-rW',r.place.NODE],text=True).splitlines()
           if line.startswith('00000000064df508 ') and 'memcpy@' in line))

def compare(out):
    path, = out.glob('projection.projection*.o')
    obj = r.key.Object(path)
    _,sym,sec,raw = r.key.select([obj],'construct',0)
    assert len(raw)==len(target)
    tokio = [r.key.Object(f) for f in out.glob('projection.tokio*.o')]
    fields,records = [],[]
    for off,k,a,(name,s,v,n,_) in obj.rela(sec):
        if off in local:
            part,dest = local[off]
            assert part in name
        else:
            dest, = [d for part,d in bindings.items() if part in name]
        assert k in (2,4,9) and (k==9)==(dest>=0x64df000)
        assert a==(12 if off==0x2b3 else -4) and raw[off:off+4]==bytes(4)
        data = None
        if off in (0xc3,0x1c0,0x203):
            data = obj.data[s][v:v+(n or 8)]
            assert data==image[dest:dest+len(data)]
        if off in (0x187,0x2a4,0x2b3,0x3c6):
            data = obj.data[s]
            if off==0x187:
                assert len(data)==24
            else:
                assert data==image[dest-8192:dest-8192+len(data)]
                entries = list(obj.rela(s))
                if off==0x3c6:
                    assert [i[0] for i in entries]==[0,24,32,40]
                    assert all(x in y[3][0] for x,y in zip(['drop_in_place','vtable.shim','7factory28','7factory28'],entries))
                else:
                    (i,t,b,(_,seg,base,*_)), = entries
                    assert (i,t)==(0,1) and len(data)==32
                    assert obj.data[seg][base+b:base+b+16]==image[0x450150:0x450160]
        if name.startswith('anon.'):
            data, = [o.data[section][pos:pos+size] for o in tokio
                     for label,section,pos,size,_ in o.symbols if label==name and size]
            if off==0x46f:
                assert data[16:]==image[dest-8192+16:dest-8192+24]
            else:
                assert data==image[dest:dest+len(data)]
        fields.append((off,dest+a))
        records.append(dict(offset=off,kind=k,addend=a,symbol=name,destination=dest,
                            resolved=rel.get(dest),literal=data.hex() if data else None))
    placed = r.place.link(raw,pc,fields)
    diff = [i for i,(x,y) in enumerate(zip(placed,target)) if x!=y]
    print(sym,len(raw),len(fields),len(diff),diff)
    assert len(diff)==48 and len(fields)==40
    for j,(off,value) in enumerate(fields):
        assert target[off:off+4]==placed[off:off+4]
        bad = fields.copy()
        bad[j]=(off,value+1)
        assert r.place.link(raw,pc,bad)[off:off+4]!=target[off:off+4]
    instructions = r.target(pc)
    differences = []
    for ins in r.md.disasm(placed,pc):
        other = instructions[ins.address]
        if ins.bytes!=other.bytes:
            assert ins.mnemonic==other.mnemonic and '[rsp +' in ins.op_str
            before = int(ins.op_str.split('[rsp + ')[1].split(']')[0],16)
            after = int(other.op_str.split('[rsp + ')[1].split(']')[0],16)
            assert 0x140 <= before < 0x600
            assert after == before + (608 if before < 0x3a0 else -608)
            assert ins.op_str.replace(hex(before),hex(after))==other.op_str
            differences.append([hex(ins.address),ins.op_str,other.op_str])
    assert len(differences)==24
    # Reject every single-byte change against the observed difference set.
    for i in range(len(placed)):
        bad = bytearray(placed)
        bad[i] ^= 1
        assert [(j,b) for j,b in enumerate(bad) if b!=target[j]] != [(j,placed[j]) for j in diff]
    print('24 stack differences, 40 destination shifts and 1402 mutations rejected')
    return dict(target_sha256=r.place.SHA,source_sha256=sha(source.encode()),start=pc,
                label='IP pool constructor',ownership='first-party',size=len(raw),fde=r.fdes[pc][1],
                symbol=sym,source_body_sha256=sha(raw),target_body_sha256=sha(target),
                raw=raw.hex(),target=target.hex(),raw_equal=sum(x==y for x,y in zip(raw,target)),
                placed_equal=len(raw)-len(diff),differences=differences,bindings=records),placed

a,b = sys.argv[1:]
result,blob = compare(Path(a)/'pool')
assert (result,blob)==compare(Path(b)/'pool')
(p/'candidate.hex').write_text(blob.hex()+'\n', encoding="utf-8")
(p/'results.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
