"""Offline rank producer placement, Linux AMD64, node #115."""
import hashlib
import os
from pathlib import Path
from struct import unpack_from, iter_unpack
import subprocess
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

if not __debug__:
    raise RuntimeError("assertions required")
root = Path(__file__).resolve().parents[3]
os.chdir(root)
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
node = Path('artifacts/node/115/hl-node')
assert hashlib.sha256(node.read_bytes()).hexdigest() == digest
print('node115', digest)
build = root / 'work/r57'
env = dict(os.environ, CARGO_TARGET_DIR=str(build),
           RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0')
print(subprocess.check_output(['rustc','+1.95.0','-V'], text=True).strip())
cmd = ('cargo +1.95.0 build --offline -j2 --release --locked --bin recon '
       '--manifest-path src/node115-risk-rank-collect/Cargo.toml').split()
result = subprocess.run(cmd, env=env, capture_output=True)
if result.returncode:
    raise RuntimeError(result.stderr.decode()[-1500:])

target = ELFFile(node.open('rb'))
def section(e, name):
    return e.get_section_by_name(name)

def read(addr, n):
    off, = target.address_offsets(addr, n)
    target.stream.seek(off)
    return target.stream.read(n)

def i32(b, i):
    return unpack_from('<i', b, i)[0]

def dest(b, va, i):
    return va+i+4+i32(b,i)

def frame(va, size):
    h = section(target,'.eh_frame_hdr')
    hdr = h.data()
    assert hdr[:4] == bytes.fromhex('011b033b')
    base = h['sh_addr']
    f, = [base+y for x,y in iter_unpack('<ii',hdr[12:]) if base+x == va]
    data = read(f,4+i32(read(f,4),0))
    assert dest(data,f,8)-4 == va and i32(data,12)==size
    print('FDE', hex(f), hex(va), size)
    return f,data

def relocs(e, name):
    tab = section(e,'.rela'+name)
    sym = e.get_section(tab['sh_link'])
    return {r['r_offset']:(r['r_info_type'],sym.get_symbol(r['r_info_sym']),r['r_addend'])
            for r in tab.iter_relocations()}

def obj(needle):
    found = []
    for path in (build/'release/deps').glob('recon-*.recon.*.rcgu.o'):
        with path.open('rb') as file:
            for s in ELFFile(file).iter_sections():
                if s.name.startswith('.text.') and needle in s.name and '6ranked' in s.name:
                    found.append((path,s.name))
    (path,name), = found
    return ELFFile(path.open('rb')), name

def code(e,name,va):
    body = section(e,name).data()
    refs = relocs(e,name)
    f,record = frame(va,len(body))
    raw = read(va,len(body))
    fields = {p+j for p in refs for j in range(4)}
    diff = {i for i,x in enumerate(body) if raw[i]!=x}
    assert diff <= fields
    print(name, 'equal',len(body)-len(diff),'of',len(body),'hex',body.hex())
    for p,(t,s,a) in refs.items():
        assert t in (2,4,9) and a == -4 and body[p:p+4]==bytes(4)
        print(hex(p),{2:'PC32',4:'PLT32',9:'GOTPCREL'}[t],s.name,a)
    return body,refs,raw,f,record

va,peer = 0x457d950,0x457da80
e,name = obj('13with_producer')
b,r,raw,f,record = code(e,name,va)
assert len(b)==298 and len(r)==11
assert '8IntoIterRAhj14_' in name
bridge,drop = 0x3ebd810,0x4534c70
other,helper = obj(r[151][1].name)
assert helper == '.text.'+r[151][1].name
hb,hr,ht,_,_ = code(other,helper,bridge)
assert len(hb)==554 and any('12consume_iter' in s.name and dest(ht,bridge,p)==0x3913ec0
                            for p,(_,s,_) in hr.items())
drain = '.text.'+r[256][1].name
assert '5DrainRAhj14_' in drain
db,_,_,_,_ = code(e,drain,drop)
assert len(db)==192

frame(peer,298)
neighbor = read(peer,298)
skip = {p+j for p in r for j in range(4)}
assert [(i,x,neighbor[i]) for i,x in enumerate(b) if i not in skip and x!=neighbor[i]] == [
    (193,3,4),(275,3,4)]
places = {p:dest(neighbor,peer,p) for p in r if p not in (151,256)}
assert dest(neighbor,peer,151)!=bridge and dest(neighbor,peer,256)!=drop
places.update({151:bridge,256:drop})
relative = {v:a for v,t,a in iter_unpack('<QQq',section(target,'.rela.dyn').data()) if t==8}
for p,marker,address in [(100,'global_registry',0x5bbc210),(198,'_rjem_sdallocx',0x635de30),
                         (280,'_rjem_sdallocx',0x635de30),(241,'5panic',0x1680e60),
                         (294,'panic_in_cleanup',0x1680cab)]:
    assert marker in r[p][1].name and relative[places[p]]==address
    print('GOT',hex(places[p]),marker,hex(address))
assert places[78]==0x5bbd780 and 'WORKER_THREAD_STATE' in r[78][1].name
plt = section(target,'.plt')
j = (places[288]-plt['sh_addr'])//16-1
rel = section(target,'.rela.plt').get_relocation(j)
assert section(target,'.dynsym').get_symbol(rel['r_info_sym']).name==r[288][1].name=='_Unwind_Resume'
def data(s):
    return e.get_section(s['st_shndx']).data()[s['st_value']:][:s['st_size']]
msg = data(r[223][1])
assert len(msg)==47 and msg==read(places[223],47)
loc = r[230][1]
locname = e.get_section(loc['st_shndx']).name
kind,path,add = relocs(e,locname)[0]
assert kind==1 and add==0
n,line,col = unpack_from('<QII',data(loc),8)
m,l,c = unpack_from('<QII',read(places[230],24),8)
assert n+1==len(data(path)) and data(path)[n:]==bytes(1) and (line,col)==(l,c)==(197,9)
assert data(path)[:n].endswith(b'/rayon-1.10.0/src/vec.rs')
assert read(relative[places[230]],m).endswith(b'/z_vendor/rayon/src/vec.rs')
print(msg, 'vec.rs',line,col,'path prefix differs')

def compare(candidate):
    assert len(candidate)==len(b)
    assert all(x==candidate[i] for i,x in enumerate(b) if i not in skip)
    for p,address in places.items():
        assert i32(candidate,p)==address+r[p][2]-(va+p)

compare(raw)
for offset in sorted(places):
    print("placement",hex(offset),hex(places[offset]),"peer" if offset not in (151,256) else "registered helper")
print('placed 298/298')
md = Cs(CS_ARCH_X86,CS_MODE_64)
ins = list(md.disasm(raw,va))
assert sum(i.size for i in ins)==298
starts = {i.address for i in ins}
for i in ins:
    if i.mnemonic.startswith('j'):
        assert int(i.op_str,16) in starts
    if i.mnemonic in ('call','lea','jb','shl','ret','ud2'):
        print(hex(i.address), (i.mnemonic+" "+i.op_str).strip())
eh = section(e,'.eh_frame').data()
er = relocs(e,'.eh_frame')
u, = [p-8 for p,(t,s,a) in er.items() if t==2 and a==0 and e.get_section(s['st_shndx']).name==name]
ls = '.gcc_except_table.'+name[6:]
t,s,a = er[u+17]
assert t==2 and a==0 and e.get_section(s['st_shndx']).name==ls
assert len(record)==116 and record[:4]==eh[u:u+4] and record[12:17]==eh[u+12:u+17]
assert record[21:]==eh[u+21:u+116]
lsda = section(e,ls).data()
addr = f+17+i32(record,17)
assert len(lsda)==28 and lsda==read(addr,28)
print('FDE CFI+padding',record[21:].hex(),'LSDA',hex(addr),lsda.hex())
assert lsda[:22]==bytes.fromhex('ff9b150111629301f70100fa010aa402018402260000')
for start,end,pad in [(98,245,247),(250,260,292)]:
    assert all(va+x in starts for x in (start,end,pad))
    print('protected',hex(va+start),hex(va+end),'landing',hex(va+pad))
for p in [151,256,230,193]:
    bad = bytearray(raw)
    bad[p] ^= 1
    try:
        compare(bad)
    except AssertionError:
        print('rejected flip',hex(p))
    else:
        raise AssertionError('accepted corruption')
