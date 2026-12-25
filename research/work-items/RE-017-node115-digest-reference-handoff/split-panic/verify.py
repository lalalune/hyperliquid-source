"""Resolve the two history split failure paths using linked Rust and #115."""
import hashlib, json, re, struct, subprocess, tempfile
from pathlib import Path
import capstone as cs
from capstone.x86 import X86_REG_RIP, X86_OP_MEM

base = Path(__file__).relative_to(Path.cwd()).parent.parent / 'history-rank'
src = Path('src/node115-digest-reference-handoff')
target = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha = lambda b: hashlib.sha256(b).hexdigest()
run = lambda *args: subprocess.check_output(args, text=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
names = ['VoteHistory::split_off','core::option::unwrap_failed','core::panicking::panic',
         'core::panicking::panic_fmt','__rustc::rust_begin_unwind']
addresses = [0x4de4560,0x1680c10,0x1680e60,0x1680e80,0x5c826c0]


def inspect(path, native):
    data = path.read_bytes()
    if not __debug__:
        raise RuntimeError("enable assertions")
    assert not native or sha(data)==target
    frames = {int(a,16):int(b,16) for a,b in re.findall(
        r'pc=(\w+)\.\.(\w+)',run('readelf','-wf',path))}
    segments = [list(map(lambda x:int(x,16),l.split()[1:5]))
                for l in run('readelf','-Wl',path).splitlines() if l.strip().startswith('LOAD ')]
    def read(a,n):
        i, = [off+a-start for off,start,_,size in segments if start<=a and a+n<=start+size]
        return data[i:i+n]
    rel = {int(s[0],16):int(s[3],16) for l in run('readelf','-Wr',path).splitlines()
           if ' R_X86_64_RELATIVE ' in l for s in [l.split()]}
    if native:
        addr = addresses
    else:
        syms = [l.split(maxsplit=3) for l in run('nm','-SC',path).splitlines()]
        addr = []
        for name in names:
            a,n,_,_ = next(s for s in syms if len(s)==4 and s[3].endswith(name))
            addr.append(int(a,16))
            assert frames[addr[-1]]==addr[-1]+int(n,16)
    report = []
    def record(a,root):
        raw = read(a,frames[a]-a)
        rows = list(md.disasm(raw,a))
        assert sum(i.size for i in rows)==len(raw)
        ops = {i.address:i for i in rows}
        out = dict(start=hex(a),end=hex(frames[a]),sha256=sha(raw))
        if root:
            flat,tree = (0xc9,0x46) if native else (0xdc,0x4b)
            j,k = ops[a+flat],ops[a+tree]
            assert j.mnemonic=='jb' and k.mnemonic=='je'
            assert read(j.address-10,10).hex()=='498b6e184989ef4929c7'
            assert read(k.address-5,5).hex()==('48837d0000' if native else '49833c2400')
            start = j.operands[0].imm
            assert k.operands[0].imm==start+25
            out['guards'] = [read(a,tree+6).hex(),read(a+(0xb4 if native else 0xc4),31 if native else 30).hex()]
            rows = [i for i in rows if start<=i.address<start+38]
            assert [i.mnemonic for i in rows]==['lea','lea','mov','call','lea','call']
            assert rows[2].op_str=='esi, 0x25'
        else:
            start = a
        refs, calls, locations, messages = [], [], [], []
        slots = []
        for i in rows:
            for o in i.operands:
                if o.type!=X86_OP_MEM or o.mem.base!=X86_REG_RIP:
                    continue
                dest = i.address+i.size+o.mem.disp
                assert i.disp_size==4
                refs.append([i.address-start+i.disp_offset,hex(dest)])
                if i.mnemonic=='call':
                    slots.append([hex(dest),read(dest,8).hex(),hex(rel[dest])])
                    calls.append(hex(rel[dest]))
                elif root and dest in rel:
                    buf = read(dest,24)
                    _,n,line,col = struct.unpack('<QQII',buf)
                    locations.append([buf.hex(),hex(rel[dest]),read(rel[dest],n).decode(),line,col])
                else:
                    messages.append(read(dest,18 if root else 43).decode())
        out.update(code=read(start,sum(i.size for i in rows)).hex(),refs=refs,calls=calls,
                   slots=slots,locations=locations,messages=messages,block=hex(start))
        report.append(out)
    for n,a in enumerate(addr):
        record(a,n==0)
    if native:
        record(0x4de55d0,True)
    terminal = 0x5c78380 if native else int(next(s[0] for s in syms
        if len(s)==4 and '::__rust_end_short_backtrace::<std::panicking::panic_handler::' in s[3]),16)
    validate(report,addr+[terminal])
    return report


def validate(report,addr):
    for row,edges in zip(report,[[3,1],[2],[3],[4],[5],[3,1]]):
        if edges:
            assert row['calls']==[hex(addr[i]) for i in edges]
    return report


def build():
    with tempfile.TemporaryDirectory() as tmp:
        run('cargo','build','--offline','--locked','--release','--manifest-path',
            base/'Cargo.toml','--target-dir',tmp)
        return inspect(Path(tmp)/'release/retention',False)


def compare(a,b):
    x,y = bytes.fromhex(a['code']),bytes.fromhex(b['code'])
    assert len(x)==len(y)
    fields = [p for p,_ in a['refs']]
    assert fields==[p for p,_ in b['refs']]
    diffs = [i for i in range(len(x)) if x[i]!=y[i]]
    assert set(diffs)<=set(i for p in fields for i in range(p,p+4))
    assert a['messages']==b['messages']
    assert [l[:1]+l[2:] for l in a['locations']]==[l[:1]+l[2:] for l in b['locations']]
    return diffs


node = inspect(Path('artifacts/node/115/hl-node'),True)
rust = build()
assert rust==build()
diffs = [compare(row,rust[i%5]) for i,row in enumerate(node)]
assert node[0]['locations']==node[5]['locations'] and len(node[0]['locations'])==2
assert node[0]['messages']==['`at` out of bounds']
controls = 0
for index,entry in enumerate(node):
    for n in range(len(entry['calls'])):
        mutant = json.loads(json.dumps(node))
        mutant[index]['calls'][n] = '0x0'
        try:
            validate(mutant,addresses+[0x5c78380])
        except AssertionError:
            controls+=1
        else:
            raise AssertionError('redirect survived')
for key in ['locations','messages','code']:
    for idx in range(len(node[0][key]) if key!='code' else 1):
        row = json.loads(json.dumps(node[0]))
        if key=='locations':
            row[key][idx][2]+='x'
        elif key=='messages':
            row[key][idx]+='x'
        else:
            row[key]='00'+row[key][2:]
        try:
            compare(row,rust[0])
        except AssertionError:
            controls+=1
        else:
            raise AssertionError('mutation survived')
files = [base/'Cargo.toml',base/'Cargo.lock',base/'src/main.rs',src/'Cargo.toml',src/'timer.rs',src/'lib.rs']
print(json.dumps(dict(target=target,sources={str(p):sha(p.read_bytes()) for p in files},
                      names=names,node=node,rust=rust,raw_diffs=diffs,controls=controls),indent=2))
