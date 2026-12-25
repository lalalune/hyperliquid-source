"""Static comparison of flat split allocation and error dispatch."""
import hashlib, json, re, struct, subprocess, tempfile
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

if not __debug__:
    raise RuntimeError('assertions required')
base = Path(__file__).resolve().parent.parent.relative_to(Path.cwd())
build = base/'history-rank'
pin = json.loads((base/'split-panic/results.json').read_text())
sha = lambda b: hashlib.sha256(b).hexdigest()
run = lambda *args: subprocess.check_output(args,text=True)
for path,h in pin['sources'].items():
    assert sha(Path(path).read_bytes()) == h
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail = True
names = ['alloc::raw_vec::handle_error','alloc::raw_vec::capacity_overflow',
         'alloc::alloc::handle_alloc_error','__rustc::__rust_alloc_error_handler',
         'std::alloc::rust_oom','core::panicking::panic_fmt']
limit = (2**63-1)//80


def extract(path,node):
    data = path.read_bytes()
    if node:
        assert sha(data)==pin['target']=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
    frames = {int(a,16):int(b,16) for a,b in re.findall(
        r'pc=(\w+)\.\.(\w+)',run('readelf','-wf',path))}
    loads = [[int(x,16) for x in l.split()[1:5]] for l in run('readelf','-Wl',path).splitlines()
             if l.strip().startswith('LOAD ')]
    def read(a,n):
        i, = [o+a-v for o,v,_,z in loads if v<=a and a+n<=v+z]
        return data[i:i+n]
    lines = run('readelf','-Wr',path).splitlines()
    rel = {int(s[0],16):int(s[3],16) for l in lines if ' R_X86_64_RELATIVE ' in l for s in [l.split()]}
    if node:
        va = [0x141e264,0x141e280,0x141e251,0x5c827a0,0x5c9af00,0x1680e80]
    else:
        syms = [l.split(maxsplit=3) for l in run('nm','-SC',path).splitlines()]
        va = []
        for name in names:
            (a,n,_,_), = [s for s in syms if len(s)==4 and s[3]==name]
            va.append(int(a,16))
            assert frames[va[-1]]==va[-1]+int(n,16)
    def rip(i):
        o, = [o for o in i.operands if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP]
        assert i.disp_size==4
        return i.address+i.size+o.mem.disp
    def decode(a):
        raw = read(a,frames[a]-a)
        rows = list(md.disasm(raw,a))
        assert sum(i.size for i in rows)==len(raw)
        return raw,rows
    roots = []
    for entry in ([pin['node'][i] for i in (0,5)] if node else pin['rust'][:1]):
        a = int(entry['start'],16)
        raw,rows = decode(a)
        assert sha(raw)==entry['sha256']
        j = next(k for k,i in enumerate(rows) if i.address==a+(0xcf if node else 0xe2))
        part = rows[j:j+17+int(node)]
        assert [i.mnemonic for i in part]==['mov','shl','lea','movabs']+['dec']*int(node)+[
            'cmp','jbe','xor','call','test','je','mov','mov','mov','call','test','je','mov']
        assert [i.op_str for i in part[:3]]==['rcx, r15','rcx, 4','rsi, [rcx + rcx*4]']
        assert part[3].op_str==f'rcx, {hex(limit+int(node))}'
        if node:
            assert part[4].op_str=='rcx'
        r = part[4+int(node):]
        assert r[0].op_str=='r15, rcx' and r[1].operands[0].imm==r[4].address
        assert r[2].op_str=='edi, edi' and r[4].op_str=='rsi, rsi'
        assert r[8].op_str=='rdi, rsi' and r[10].op_str=='rax, rax'
        def branch(ins,count):
            k = next(k for k,i in enumerate(rows) if i.address==ins.operands[0].imm)
            return rows[k:k+count]
        null,zero = branch(r[11],3),branch(r[5],2)
        assert null[0].op_str==zero[0].op_str=='edi, 8'
        slot = 'qword ptr [rsp]' if node else 'qword ptr [rsp + 8]'
        assert r[7].op_str==slot+', rsi' and null[1].op_str=='rsi, '+slot
        assert zero[1].op_str==('esi, esi' if node else slot+', 0')
        assert rel[rip(r[3])]==rel[rip(null[2])]==va[0]
        alloc = rip(r[9])
        if node:
            assert rel[alloc]==0x6355830
        else:
            assert any(l.startswith(f'{alloc:016x} ') and 'malloc@GLIBC_2.2.5' in l for l in lines)
        roots.append(dict(root=hex(a),fde_sha256=sha(raw),error=hex(va[0]),
            instructions=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in part+zero+null],
            slots=[l.strip() for l in lines if l.startswith((f'{alloc:016x} ',f'{rip(r[3]):016x} '))]))
    bodies = []
    for a,edges in zip(va[:5],[[1,2],[5],[3],[4],None]):
        raw,rows = decode(a)
        refs,constants,calls = [],[],[]
        for i in rows:
            if i.mnemonic not in ('call','lea') or 'rip' not in i.op_str:
                continue
            dest = rip(i)
            refs.append([i.address-a+i.disp_offset,hex(dest)])
            if i.mnemonic=='call':
                calls.append(rel[dest])
            elif dest in rel:
                buf = read(dest,24)
                _,n,line,col = struct.unpack('<QQII',buf)
                constants.append([buf.hex(),read(rel[dest],n).decode(),line,col])
            else:
                constants.append(read(dest,17).decode())
        if edges:
            assert calls==[va[e] for e in edges]
        bodies.append(dict(va=hex(a),end=hex(frames[a]),raw=raw.hex(),refs=refs,
                           calls=list(map(hex,calls)),constants=constants))
    return dict(roots=roots,bodies=bodies)


def compile_rust():
    with tempfile.TemporaryDirectory() as tmp:
        run('cargo','build','--offline','--locked','--release','--manifest-path',
            build/'Cargo.toml','--target-dir',tmp)
        return extract(Path(tmp)/'release/retention',False)


def check(x,y,fields):
    assert len(x)==len(y)
    diffs = [i for i in range(len(x)) if x[i]!=y[i]]
    assert set(diffs)<=fields
    return diffs


node = extract(Path('artifacts/node/115/hl-node'),True)
rust = compile_rust()
assert rust==compile_rust()
controls = 0
diffs = []
for a,b in zip(node['bodies'],rust['bodies'],strict=True):
    assert a['constants']==b['constants']
    pos = [p for p,_ in a['refs']]
    assert pos==[p for p,_ in b['refs']]
    fields = {i for p in pos for i in range(p,p+4)}
    x,y = bytes.fromhex(a['raw']),bytes.fromhex(b['raw'])
    diffs.append(check(x,y,fields))
    for i in set(range(len(x)))-fields:
        z = bytearray(x)
        z[i]^=1
        try:
            check(z,y,fields)
        except AssertionError:
            controls+=1
        else:
            raise ValueError(i)
print(json.dumps(dict(target=pin['target'],sources=pin['sources'],names=names,limit=limit,
                      node=node,rust=rust,diffs=diffs,controls=controls),indent=2))
