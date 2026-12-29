"""Trace startup through argc, callback and sized deallocation. Offline only."""
from pathlib import Path
from runpy import run_path
from subprocess import check_call
from hashlib import sha256
from struct import unpack_from
import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

pair = Path(__file__).resolve().parent.parent/'linux-lang-start-pairs'
lib = run_path(str(pair/'replay.py'))
node, md, run, read = (lib[k] for k in ('node','md','run','read'))
frames = {int(x[0],16):x for l in Path('work/index/node-115-fde.tsv').read_text(encoding="utf-8").splitlines()[1:]
          if (x:=l.split()) and x[0] in ('0x2cef8f0','0x5c99970','0x5ca55c0','0x635de30','0x635c6d0')}


def build(name,features):
    w = Path('work/rt91')/name
    (w/'src').mkdir(parents=True,exist_ok=True)
    for ext,dst in [('toml','Cargo.toml'),('lock','Cargo.lock'),('rs','src/main.rs')]:
        content = (pair/('probe.'+ext)).read_text(encoding="utf-8")
        if ext=='toml' and features:
            content = content.replace('"=0.6.0"','{version="=0.6.0",features=['+features+']}')
        if not (w/dst).exists() or (w/dst).read_text(encoding="utf-8")!=content:
            (w/dst).write_text(content, encoding="utf-8")
    check_call(['cargo','build','--release','--offline','--locked','-j4'],cwd=w)
    return w/'target/release/rt91'


def disp(pc,b,k):
    return pc+k+4+unpack_from('<i',b,k)[0]


def inspect(file):
    target = file==node
    rel = {int(x[0],16):int(x[3],16) for l in run('readelf','-Wr',file)
           if 'R_X86_64_RELATIVE ' in l and (x:=l.split())}
    init, = [int(l.split('INIT_ARRAY')[1].split()[0],16) for l in run('readelf','-WS',file)
             if '] .init_array ' in l]
    if target:
        pcs = [0x2cef8f0,0x5c99970,0x5ca55c0,0x635de30,0x635c6d0]
        sizes = [39,1749,18,165,5973]
        for a,n in zip(pcs,sizes):
            print(*frames[a])
            assert frames[a][1:4]==[hex(a+n),str(n),'.text']
    else:
        symbols = [l.split() for l in run('nm','-S',file) if len(l.split())==4]
        def lookup(key):
            r, = [x for x in symbols if x[-1]==key or (key[0].isdigit() and x[-1].endswith(key))]
            return int(r[0],16),int(r[1],16)
        pcs,sizes = zip(*(lookup(k) for k in ('main','19lang_start_internal','12init_wrapper',
                                               '_rjem_sdallocx','_rjem_je_sdallocx_default')))
        assert sizes[:3]==(39,1749,18)
        unwind = '\n'.join(run('readelf','-wf',file))
        for a,n in zip(pcs,sizes):
            assert f'pc={a:016x}..{a+n:016x}' in unwind
    main,lang,ctor,sd,slow = pcs
    raw = [read(file,a,n) for a,n in zip(pcs,sizes)]
    for a,n,b in zip(pcs,sizes,raw):
        print(hex(a),n,sha256(b).hexdigest(),b.hex())
    m,r,c,s,h = raw
    table = disp(main,m,21)
    assert m[18:21].hex()=='488d35' and m[31:33].hex()=='ff15' and rel[disp(main,m,33)]==lang
    assert r[85:93].hex()=='48897da048897598'
    assert r[1193:1207].hex()=='488b7da0488b4598ff50284863d8'
    slot = table+r[1203]
    print('callback',hex(table),hex(slot),hex(rel[slot]))
    assert rel[table+24]!=rel[slot] and slot==table+40
    assert rel[slot]==rel[table+32]!=rel[table+24]
    if target:
        assert (table,rel[slot])==(0x6440b48,0x292c5c0)
    assert rel[init]==ctor
    cells = [disp(ctor,c,k) for k in (6,13)]
    assert cells==[disp(lang,r,k) for k in (1178,1189)]
    assert cells==([0x6500000,0x6500008] if target else [lookup(k)[0] for k in ('4ARGC.0','4ARGV.0')])
    print('init slot',hex(init),'shared cells',*map(hex,cells))
    for k in (1613,1663):
        got = disp(lang,r,k)
        assert r[k-2:k].hex()=='ff15' and rel[got]==sd
        print('cleanup',hex(lang+k-2),hex(got),hex(sd))
        assert rel.get(got+8)!=sd
    assert s[-5]==233 and disp(sd,s,len(s)-4)==slow
    print('fallback',hex(sd+len(s)-5),hex(slow))
    return list(zip(pcs,raw))


def addresses(pc,b,index):
    slots = {}
    for i in md.disasm(b,pc):
        p = i.address-pc
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                assert i.disp_size==4
                slots[p+i.disp_offset] = ('rip',i.address+i.size+i.disp)
            if op.type==X86_OP_IMM and (i.group(cs.CS_GRP_CALL) or i.group(cs.CS_GRP_JUMP)):
                if not pc<=op.imm<pc+len(b):
                    assert i.imm_size==4
                    slots[p+i.imm_offset] = ('branch',op.imm)
    assert p+i.size==len(b)
    if index in (3,4):
        k,prefix = (47,'49c7c0') if index==3 else (33,'48c7c3')
        assert b[k-3:k].hex()==prefix
        slots[k] = ('tls',unpack_from('<i',b,k)[0])
    return slots


def compare(ref,actual):
    for j,((a,t),(pc,b)) in enumerate(zip(ref,actual,strict=True)):
        if len(t)!=len(b):
            print('extent mismatch',hex(a),len(t),len(b))
            continue
        get = lib['fields'] if j==1 else lambda x,y: addresses(x,y,j)
        u,v = get(a,t),get(pc,b)
        assert u.keys()==v.keys()
        fixed = set(range(len(b)))
        for k in sorted(u):
            assert u[k][0]==v[k][0]
            fixed.difference_update(range(k,k+4))
            print(hex(a),k,u[k][0],hex(v[k][1]),hex(u[k][1]))
        diff = [k for k in sorted(fixed) if t[k]!=b[k]]
        print('comparison',hex(a),len(b),'raw',sum(x==y for x,y in zip(t,b)),
              'fixed',len(fixed),'different',diff[:10],len(diff))
        assert not diff
        broken = bytearray(b)
        broken[0] ^= 1
        assert any(t[k]!=broken[k] for k in fixed)


assert __debug__ and sha256(node.read_bytes()).hexdigest()==lib['digest']
print(lib['digest'],cs.__version__)
for tool in ('rustc','cargo','gcc','readelf','nm'):
    print(run(tool,'--version')[0])
ref = inspect(node)
placed = Path('research/work-items/RE-002-node115-jemalloc-source-link/linked-code.bin').read_bytes()
assert sha256(placed).hexdigest()=='b8849a4a3fbd2e57104fe46e81b39073fa0f42248068716f01ed51438786df9e'
for (a,t),offset in zip(ref[3:],(84307,78334),strict=True):
    assert placed[offset:offset+len(t)]==t and placed[offset+1:offset+1+len(t)]!=t
    print('prior placed native match',hex(a),offset,len(t))
for name,features in [('deps',''),('prof','"profiling"'),('both','"stats","profiling"')]:
    print('build',name,features or 'default')
    elf = build(name,features)
    assert 'Linker: LLD 22.1.2' in '\n'.join(run('readelf','-p','.comment',elf))
    config, = (elf.parent/'build').glob('tikv-jemalloc-sys-*/out/build/Makefile')
    for line in config.read_text(encoding="utf-8").splitlines():
        if line.startswith(('CONFIGURE_CFLAGS :=','SPECIFIED_CFLAGS :=')):
            print(line.rstrip())
    hdr = (config.parent/'include/jemalloc/internal/jemalloc_internal_defs.h').read_text(encoding="utf-8")
    print('native defines', [key for key in ('JEMALLOC_PROF','JEMALLOC_STATS')
                              if '#define '+key+' ' in hdr])
    result = inspect(elf)
    assert [len(b) for _,b in result[3:]]==([152,3364] if name=='deps' else [165,4498])
    compare(ref,result)
