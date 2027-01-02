"""Offline, little-endian Linux #115. No operand is rewritten."""
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError('assertions required')
sha = lambda data: hashlib.sha256(data).hexdigest()
node = Path('artifacts/node/115/hl-node')
image = node.read_bytes()
assert sha(image) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
elf = ELFFile(node.open('rb'))
sections = [elf.get_section_by_name(n) for n in ('.text','.rodata','.eh_frame','.plt','.gcc_except_table')]


def read(va, size):
    s, = [s for s in sections if s['sh_addr'] <= va and va+size <= s['sh_addr']+s['sh_size']]
    off = s['sh_offset'] + va - s['sh_addr']
    return image[off:off+size]


def rel(data, at):
    if isinstance(at, bool) or at < 0:
        raise ValueError('rel offset must be non-negative')
    return struct.unpack_from('<i', data, at)[0]


with open('work/index/node-115-fde.tsv') as f:
    index = {int(r['start_va'],16):r for r in csv.DictReader(f,delimiter='\t')}


def extent(va):
    row = index[va]
    pos = int(row['fde_va'],16)
    fde = read(pos,4+rel(read(pos,4),0))
    assert pos+8+rel(fde,8) == va
    assert pos+4-rel(fde,4) == int(row['cie_va'],16)
    size = rel(fde,12)
    assert size == int(row['size']) == int(row['end_va'],16)-va > 0
    return pos, fde, read(va,size)


md = Cs(CS_ARCH_X86,CS_MODE_64)
md.detail = True


def code(va):
    data = extent(va)[2]
    ins = list(md.disasm(data,va))
    assert sum(i.size for i in ins) == len(data)
    return ins


def rip(i):
    mem, = [o.mem for o in i.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]
    return i.address+i.size+mem.disp


def calls(va, dst):
    sites = [i.address for i in code(va) if i.mnemonic=='call' and
             i.operands[0].type==X86_OP_IMM and i.operands[0].imm==dst]
    assert sites
    return [hex(x) for x in sites]


# Resolve dynamic slots by the symbol or pinned routine, outside the measured FDEs.
slots = {}
for name in ('.rela.dyn','.rela.plt'):
    for addr,info,addend in struct.iter_unpack('<QQq',elf.get_section_by_name(name).data()):
        if info == 8:
            slots[addr] = addend
        elif info & 0xffffffff in (6,7):
            slots[addr] = elf.get_section_by_name('.dynsym').get_symbol(info>>32).name

assert slots[rip(next(md.disasm(read(0x63f0a50,6),0x63f0a50)))] == '_Unwind_Resume'
for addr, value in {0x64df480:0x6355830,0x64df490:0x141e251,0x64df4a0:0x635de30,
                    0x64df508:'memcpy',0x64e7f70:0x5822490,0x64e6c38:0x58225c0,
                    0x64e7f80:0x5822710}.items():
    assert slots[addr] == value
    if isinstance(value,int):
        extent(value)

# Each entry lists required compiler symbol fragments and destinations in RELA order.
free = ('_rjem_sdallocx',0x64df4a0)
copy = ('memcpy',0x64df508)
resume = ('_Unwind_Resume',0x63f0a50)
u32 = ('bincode_forkm',0x2cd79c0)
u64 = ('bincode_forky',0x2cd7ac0)
usize = ('bincode_forkj',0x2cd7bb0)
fixed = ('3msg',0x2cd9710)
vec = [('3SigNt',0x2e3c0f0),('15decode_vec_with',0x232cfe0)]
drop = ('drop_in_place',0x2c9cbb0)
spec = {
    0x2ce1dc0: ('12GreetingHash', [u32,fixed,('3Map',0x27392f0),('anon',0x60f7b7),
        ('anon',0x456bb0),('drop_in_place',0x2cabdf0),copy,fixed,*vec,*vec,copy,
        fixed,copy,('_rjem_malloc',0x64df480),copy,free,('6Digest',0x2941350),
        drop,('handle_alloc_error',0x64df490),drop,resume,free,resume]),
    0x2e3c0f0: ('3SigNt',[('5group',0x2cd7d90)]*2),
    0x542efe0: ('3SigNt',[('5group',0x5821540)]*2),
    0x2ceaf00: ('18AbciStreamGreeting',[u32,('.rodata.',0x60c07c),('bincode_forkh',0x2cd7960),
        ('decode_vec_fn',0x232bd60),u64,('12GreetingHash',0x2ce1dc0),u64,u64,u64,
        ('anon',0x60f800),('anon',0x450980),free,free,resume]),
    0x2cd9710: ('3msg',[usize,usize,copy]),
    0x2941350: ('6Digest',[('10read_array',0x2cd7ca0)]),
    0x2cd7ca0: ('10read_array',[]),
    0x2c9cbb0: ('drop_in_place',[free,free])
}


def symbol(e,r):
    sym=e.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
    return sym.name or e.get_section(sym['st_shndx']).name


def unwind(e,sec,va):
    pos, fde, _ = extent(va)
    eh=e.get_section_by_name('.eh_frame').data()
    refs={r['r_offset']:symbol(e,r) for r in e.get_section_by_name('.rela.eh_frame').iter_relocations()}
    pc, = [a for a,s in refs.items() if s==sec.name]
    start=pc-8
    obj=eh[start:start+4+rel(eh,start)]
    assert obj[:4]==fde[:4] and obj[12:17]==fde[12:17]
    assert obj[17+obj[16]:]==fde[17+fde[16]:]
    result=dict(fde=hex(pos),fde_size=len(fde),cfi=fde[17+fde[16]:].hex())
    if fde[16]:
        assert fde[16]==4
        lsda=pos+17+rel(fde,17)
        assert lsda==int(index[va]['lsda_va'],16)
        name=refs[start+17]
        assert name==sec.name.replace('.text.', '.gcc_except_table.',1)
        table=e.get_section_by_name(name).data()
        assert read(lsda,len(table))==table
        result.update(lsda=hex(lsda),table=table.hex())
    return result


def check_body(raw,target,va,rows):
    used=set()
    for off,kind,addend,sym,dst in rows:
        assert kind in (2,4,9) and addend==-4
        assert raw[off:off+4]==bytes(4)
        assert rel(target,off)+va+off-addend==dst, (hex(va),sym)
        used.update(range(off,off+4))
    assert len(used)==4*len(rows)
    assert len(raw)==len(target)
    assert all(a==b for i,(a,b) in enumerate(zip(raw,target)) if i not in used)
    return len(raw)-len(used)


def compare(e,sec,va):
    raw=sec.data()
    target=extent(va)[2]
    rs=e.get_section_by_name('.rela'+sec.name)
    rows=[]
    for r,(label,dst) in zip(rs.iter_relocations() if rs else [],spec[va][1],strict=True):
        name=symbol(e,r)
        assert label in name,(label,name)
        rows.append((r['r_offset'],r['r_info_type'],r['r_addend'],name,dst))
        if dst in index:
            extent(dst)
        elif label=='anon':
            sym=e.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
            s=e.get_section(sym["st_shndx"])
            start=sym["st_value"]
            size=sym["st_size"] or s.data_size
            assert s.data()[start:start+size]==read(dst,size)
        else:
            assert dst in slots or dst in (0x63f0a50,0x60c07c)
    equal=check_body(raw,target,va,rows)
    ins=code(va)
    starts={i.address for i in ins}
    for i in ins:
        if i.group(CS_GRP_JUMP) and i.operands[0].type==X86_OP_IMM:
            assert i.operands[0].imm in starts
    fields={i.address-va+i.imm_offset for i in ins if i.imm_size==4 and i.mnemonic=='call'}
    fields.update(i.address-va+i.disp_offset for i in ins if i.disp_size==4 and
                  any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP for o in i.operands))
    assert fields=={row[0] for row in rows}
    extra=unwind(e,sec,va)
    if va==0x2ceaf00:
        table=e.get_section_by_name('.rela'+rows[1][3])
        arms=[]
        for n,r in enumerate(table.iter_relocations()):
            assert r['r_offset']==4*n and r['r_info_type']==2 and symbol(e,r)==sec.name
            arm=va+r['r_addend']-4*n
            assert arm in starts and arm==0x60c07c+rel(read(0x60c07c,24),4*n)
            arms.append(hex(arm))
        assert len(arms)==6
        extra['arms']=arms
    if va in (0x2ce1dc0,0x2e3c0f0):
        # Locate candidates without using a single branch displacement from a caller.
        skip = {o+j for o,*_ in rows for j in range(4)}
        matches = []
        for start,row in index.items():
            if int(row['size']) != len(raw):
                continue
            other = extent(start)[2]
            if all(a==b for i,(a,b) in enumerate(zip(raw,other)) if i not in skip):
                matches.append(start)
        print(hex(va), 'FDE matches', list(map(hex,matches)),file=sys.stderr)
        assert matches == ([va,0x542efe0] if va==0x2e3c0f0 else [va])
        for off in [0,rows[0][0]]:
            corrupt=bytearray(target)
            corrupt[off]^=1
            try:
                check_body(raw,corrupt,va,rows)
            except AssertionError:
                continue
            raise AssertionError('corrupted body accepted')
    print(f'{va:#x} size={len(raw)} raw={sum(a==b for a,b in zip(raw,target))} '
          f'nonrel={equal} relas={len(rows)} CFI ok',file=sys.stderr)
    return dict(symbol=sec.name[6:],size=len(raw),instructions=len(ins),
                target_sha256=sha(target),object_sha256=sha(raw),unplaced_hex=raw.hex(),
                nonrel_equal=equal,relocations=rows,**extra)


found={}
for path in sorted(Path(sys.argv[1]).glob('l1.l1*.rcgu.o')):
    with path.open('rb') as f:
        e=ELFFile(f)
        for sec in e.iter_sections():
            if not sec.name.startswith('.text.'):
                continue
            for va,(label,_) in spec.items():
                if label in sec.name and sec.data_size==int(index[va]['size']):
                    assert va not in found
                    found[va]=compare(e,sec,va)
assert found.keys()==spec.keys()
for body in found.values():
    for _,_,_,name,dst in body['relocations']:
        if dst in found:
            assert name.removeprefix('.text.')==found[dst]['symbol']

edges={}
for src,dsts in {
    0x5820e50:[0x542efe0],0x58253f0:[0x542efe0],0x5821540:[0x5821250],
    0x26fe940:[0x2ceaf00],0x2ceaf00:[0x2ce1dc0],0x2ce1dc0:[0x232cfe0,0x2cd9710,0x27392f0],
    0x232cfe0:[0x2cd7ac0],0x2e3c0f0:[0x2cd7d90],0x2cd7d90:[0x2cd7ac0],
    0x27392f0:[0x2cd7ca0,0x232c5f0,0x2dafd30,0x2dd25f0],
    0x2dd25f0:[0x232be90,0x2318520],0x2dafd30:[0x2318520],
    0x24e80f0:[0x2cd7d20,0x2cd7830],0x2455370:[0x2cd7d20,0x2cd7830],
    0x2cd7830:[0x2cd7d90]
}.items():
    edges[hex(src)]={hex(d):calls(src,d) for d in dsts}
assert edges['0x26fe940']['0x2ceaf00']==['0x26fea2f','0x26feb56','0x26fef03']
assert edges['0x2ceaf00']['0x2ce1dc0']==['0x2ceaf98']
for src,addr,dst in [(0x27392f0,0x273934c,0x24e80f0),(0x2dd25f0,0x2dd25fd,0x2455370)]:
    assert rip(next(i for i in code(src) if i.address==addr))==dst
for src,slot in [(0x2cd79c0,0x64e7f70),(0x2cd7ac0,0x64e6c38),(0x2cd7bb0,0x64e7f80)]:
    assert slot in [rip(i) for i in code(src) if i.mnemonic=='call']
# Validate the vector callback transfer and the fork's 1 MiB preallocation cap.
loop = {i.address:(i.mnemonic,i.op_str) for i in code(0x232cfe0)}
assert loop[0x232cff1] == ('mov','r14, rdx')
assert loop[0x232d067] == ('cmp',f'r12, {1048576//72:#x}')
assert loop[0x232d11c] == ('cmp','rax, 0x48')
assert loop[0x232d126] == ('add','rax, -0x48') or loop[0x232d126] == ('add','rax, 0xffffffffffffffb8')
assert loop[0x232d136] == ('call','r14')
# Prior placed comparison objects anchor the external fork destinations.
prior={}
for packet,file,locations in [
    ('bincode-fork-cross-cgu-reloc-placements','linked-code.bin',
     [(0x2cd79c0,521),(0x2cd7ac0,764),(0x2cd7bb0,993)]),
    ('serialization-relocations-raw-equal-wave2','placed-code.bin',
     [(0x232bd60,1212),(0x232cfe0,1507)]),
    ('bincode-fork-residual-reloc-placements','linked-code.bin',[(0x2cd7d90,0),(0x5821540,540)])
]:
    path=Path('research/work-items')/('RE-005-node115-'+packet)/file
    data=path.read_bytes()
    for addr,off in locations:
        body=extent(addr)[2]
        assert data[off:off+len(body)]==body
        prior[hex(addr)]=[str(path),off,len(body),sha(body)]
print('seven previous fork comparisons checked',file=sys.stderr)
print('corrupt opcodes and rel32 rejected in both lower candidates',file=sys.stderr)
print(json.dumps(dict(target=sha(image),prior=prior,edges=edges,bodies={hex(k):v for k,v in found.items()}),
                 sort_keys=True,indent=1))
