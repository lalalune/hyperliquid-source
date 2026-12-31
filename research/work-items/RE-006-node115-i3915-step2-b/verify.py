"""RE-006 #3915. Static comparison and offline interpreter replay of both callers."""
import hashlib
import io
import json
import os
import platform
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Assertions required")
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/i3915-step2-b"
BASE = "73eb63e2fdfedda0ee6f19f0279163ceaad502af"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = ROOT / "artifacts/node/115/hl-node"
PRIOR = "research/work-items/RE-006-node115-orderbook-p03-lifecycle/book.rs"
FLAGS = """rustc +1.95.0 -Aunused-unsafe --edition=2021 -Copt-level=3 -Coverflow-checks=yes
-Crelocation-model=pie -Ccodegen-units=3 --crate-type=staticlib -Clto=thin -Csave-temps""".split()
sha = lambda data: hashlib.sha256(data).hexdigest()
def pinned_inputs():
    # Load the exact inputs even if main later edits these files. Only the
    # relevant blob is read from local history in that case.
    for line in (HERE / "inputs.sha256").read_text().splitlines():
        digest, name = line.split()
        path = ROOT / name
        blob = path.read_bytes() if path.exists() else b""
        if sha(blob) != digest:
            blob = subprocess.check_output(["git","show",BASE+":"+name],cwd=ROOT)
        assert sha(blob)==digest
        out = WORK/name
        out.parent.mkdir(parents=True,exist_ok=True)
        out.write_bytes(blob)


pinned_inputs()
sys.path.insert(0,str(WORK/'tools'))
import paths as p

def instructions(code, base):
    md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(code,base))
    assert ins and ins[-1].address+ins[-1].size == base+len(code)
    starts = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in starts
    return ins

def extract(path):
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    syms = obj.get_section_by_name('.symtab')
    for name in p.STARTS:
        symbols = syms.get_symbol_by_name(name)
        if not symbols:
            continue
        sym, = symbols
        idx = sym['st_shndx']
        if idx == 'SHN_UNDEF':
            continue
        sec = obj.get_section(idx)
        assert sec.name == '.text.'+name and sym['st_value']==0 and sym['st_info']['type']=='STT_FUNC'
        raw = sec.data()
        assert len(raw)==sym['st_size']
        rel = obj.get_section_by_name('.rela'+sec.name)
        assert rel['sh_info']==idx
        rows = []
        for r in rel.iter_relocations():
            s = syms.get_symbol(r['r_info_sym'])
            symbol = s.name or obj.get_section(s['st_shndx']).name
            if r['r_info_type'] == 2:
                # Classify by contents and size, independent of .Lanon numbering.
                content = obj.get_section(s['st_shndx']).data()
                if len(content) == 43:
                    assert content == b"called \x60Result::unwrap()\x60 on an \x60Err\x60 value"
                elif len(content) == 32:
                    assert content[0:24] == struct.pack('<QQQ',0,0,1)
                else:
                    assert len(content) == 24
                symbol += ':' + content.hex()
            rows.append([r['r_offset'],r['r_info_type'],r['r_addend'],symbol])
        yield name, (raw, rows)

def read_objects(tmp):
    rows = [pair for obj in sorted(tmp.glob("level.level.*.rcgu.o")) for pair in extract(obj)]
    assert sorted(k for k,_ in rows)==sorted(p.STARTS)
    return dict(rows)

def build():
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        folder = Path(tmp) / 'caller'
        folder.mkdir()
        model = (HERE / 'level.rs').read_bytes()
        (folder / 'level.rs').write_bytes(model)
        prior = Path(tmp) / Path(PRIOR).parent.name
        prior.mkdir()
        (prior / 'book.rs').write_bytes((WORK/PRIOR).read_bytes())
        subprocess.run(FLAGS+['level.rs'],cwd=folder,check=True,env={**os.environ,'TMPDIR':tmp})
        return read_objects(folder)

def resolve(sym,kind):
    if kind == 2:
        return {43:('unwrap_text',0x91f9eb),32:('debug_vtable',0x64a35e0),
                24:('level_location',0x64a3508)}[len(bytes.fromhex(sym.split(':')[1]))]
    if kind == 9:
        key, = [k for k in p.GOT if k == sym or sym.endswith(k)]
        return key, p.GOT[key]
    assert kind == 4
    roles = {'grow_one':'grow','..Event$':'event_drop','..Level$':'level_drop',
             '..Row$':'row_drop','..Terms$':'terms_drop','..Waiting$':'waiting_drop',
             '..Slot$':'slot_drop'}
    key = next((k for marker,k in roles.items() if marker in sym),sym)
    return key, (p.DIRECT | p.EXTRA)[key]

def place(raw, rows, base):
    data = bytearray(raw)
    fields = []
    prev = 0
    for off, kind, add, sym in rows:
        assert off >= prev and raw[off:off+4] == bytes(4) and add == -4
        role, address = resolve(sym,kind)
        struct.pack_into('<i',data,off,address+add-base-off)
        prev = off+4
        fields.append([off,kind,add,sym,role,address])
    return bytes(data),fields

def cases():
    for kind in ('long','short','flat','tree','miss','tree_empty','tree_miss','survivor'):
        for n in (None,0,1,3):
            for side in (0,1):
                yield (kind,n,side,375,False,10,14)
                yield (kind,n,side,375,True,10,14)
    for kind in ('long','short','flat','tree'):
        yield (kind,2,0,0,True,266,0,1)
        yield (kind,3,1,p.MIN-1,True,p.MAX,255,1)
        yield (kind,1,1,75,True,7,1,4,True)
        yield (kind,0,0,375,True,7,1,4,False,False)
    for kind in ("flat","tree","miss","survivor"):
        yield (kind,2,1,375,True,7,1,2)
    for kind in ('bound','missing','vacant','flat'):
        yield (kind,None,1,-1,False,10,2)


def check_case(name, case, result):
    """Explicit hypotheses in addition to the paired trace comparator."""
    kind,n,side,px,active,code,reason,*opts = case
    trace = result['trace']
    labels = [row[0] for row in trace]
    wait = kind in ('long','short')
    early = kind in ('bound','missing','vacant')
    fail = len(opts)>1 and opts[1]
    no_reserve = len(opts)>2 and not opts[2]
    event_capacity = opts[0] if opts else 4
    expected = 0 if early else 'unwrap_failed' if px < 0 else 'handle_error' if fail else 1
    assert result['returned'] == expected
    assert result['user'][:2] == [int(not wait),0]
    live = 1+int(active and (wait or expected!=1))
    assert result['user'][2:] == [live,live]
    assert ('remove_id' in labels) == (not wait)
    if early or px < 0:
        assert result['length']==1 and 'release' not in labels
        assert ('forget_client' in labels) == (kind!='missing')
        return
    if not wait:
        assert result['total']==13 and result['slab']==[1,1,2]
        assert result['diff'] == (struct.pack('<QQQ',px,p.ASSET,p.ID)+p.USER+bytes([side])).hex()
        assert ('remove_level' in labels) == (kind in ('tree','flat'))
        if kind == 'flat':
            assert result['level_count']==1
        if kind == 'survivor':
            assert result['level_count']==2 and result['survivor']==[0,1,0,1,1]
    else:
        assert result['total']==50 and result['slab']==[2,2,0]
    size = 2 if wait else 3  # includes a preexisting event
    if fail:
        assert trace[-1]==['handle_error',size-1,8,n*32]
        assert 'release' not in labels and 'count_'+name not in labels
        assert result['length']==size-1
        return
    assert result['length']==size
    assert [a for a in trace if a[0]=='forget_client']==[['forget_client',2 if wait else 1]]
    assert [a for a in trace if a[0]=='release']==[['release',size,side,px,0 if wait else 37]]
    counts = [a for a in trace if a[0].startswith('count_')]
    assert counts == ([['count_'+name,size,code]] if wait or active else [])
    growth = [a for a in trace if a[0]=='grow']
    assert growth == ([['grow',event_capacity]] if event_capacity < size else [])
    assert labels.count('_rjem_malloc')==int(bool(n))
    assert labels.count('clone_rows')==int(not wait and n is not None)
    assert labels.count('_rjem_sdallocx')==int(n is not None and not no_reserve)
    if n is not None:
        assert result['event']['extra']==p.EXTRA_WORD
        if not no_reserve:
            assert labels.index('release') < labels.index('_rjem_sdallocx')


def differential(image,name,code):
    target = p.Replay(image,name,b'')
    source = p.Replay(image,name,code)
    observations = []
    reached = [set(),set()]
    for case in cases():
        observed = target.fixture(*case)
        rebuilt = source.fixture(*case)
        assert observed==rebuilt, (name,case,observed,rebuilt)
        check_case(name,case,observed)
        for i,vm in enumerate((target,source)):
            limit = 2868 if i==0 else len(code)
            reached[i].update(a-vm.base for a in vm.seen if 0<=a-vm.base<limit)
        observations.append([case,target.steps,source.steps,observed])
    print(name, len(observations), 'paired fixtures, equal traces and state')
    print(name,'distinct caller PCs (target/Rust)',*[len(x) for x in reached])
    assert {0x49e,0x88c,0x938,0x9da,0x53c,0x8cf} <= reached[0]
    # Change a single field of the transferred Slot after the actual unlink.
    case = ('flat',2,1,375,True,10,14)
    normal = target.fixture(*case)
    probes = []
    for off,width,value in ((0x68,8,266),(0xe0,8,93),(0xe8,8,93),(0xd2,1,0),(0xb0,8,790),(0x90,8,119)):
        probe = (off,width,value)
        observed = target.fixture(*case,probe=probe)
        assert observed == source.fixture(*case,probe=probe)
        assert observed['trace'][-3]==['count_'+name,3,10]
        assert observed['trace'][-2]==['release',3,0 if off==0xd2 else 1,
                                        790 if off==0xb0 else 375,93 if off==0xe0 else 37]
        assert observed['event']['extra']==(119 if off==0x90 else p.EXTRA_WORD)
        assert (observed==normal)==(off in (0x68,0xe8))
        probes.append([probe,observed])
    changed = ('flat',2,1,375,True,266,14)
    before = target.fixture(*changed)
    assert before==source.fixture(*changed)
    assert before['trace'][-3]==['count_'+name,3,266]
    print(name, 'before unlink code 266 -> 266, returned code 266 -> 10, returned size 93 -> 93')
    return dict(fixtures=observations, reached=[sorted(x) for x in reached], baseline=[case,normal], returned_slot=probes, before=[changed,before])


def read(image,va,n):
    offset = image.offset(va)
    return image.blob[offset:offset+n]


def body(image,va):
    _,end = image.exact_fde(va)
    return read(image,va,end-va)


def links(image):
    dynamic = {}
    elf = ELFFile(open(NODE,'rb'))
    dyn = elf.get_section_by_name('.dynsym')
    slots = {addr:key for key,addr in p.GOT.items()}
    for addr,kind,addend,idx in image.relocations():
        if addr not in slots:
            continue
        key = slots[addr]
        if key in ('memcpy','memcmp','memmove'):
            assert kind==6 and addend==0 and dyn.get_symbol(idx).name==key
        else:
            assert kind==8 and addend==p.DEST[key] and idx==0
        dynamic[key]=[addr,kind,addend,idx]
    assert dynamic.keys()==p.GOT.keys()
    elf.stream.close()
    loc = image.location(0x64a3508,image.relative())
    assert loc == ('l1/src/book/level.rs',32,54)
    fdes = [r for r in p.x.eh_frame_records(image.blob,image.sections)[1]
            if r['start'] in p.STARTS.values()]
    assert len(fdes)==2
    for r in fdes:
        assert r['end']-r['start']==2868 and r['cie']==0x103d604
        addr = r['fde']
        length = int.from_bytes(read(image,addr,4),'little')+4
        assert length==84
        r['raw']=read(image,addr,length).hex()
    helpers = set(p.DIRECT.values()) | p.REAL | p.FLAT_LEVEL
    helpers.remove(p.DIRECT['_Unwind_Resume'])
    return dict(dynamic=dynamic,level_location=loc,fdes=fdes,
                debug_formatter=image.relative()[0x64a35e0+24],
                helper_fdes={hex(a):[len(body(image,a)),sha(body(image,a))] for a in sorted(helpers)})


def addresses(ins):
    """All immediate call targets and RIP-relative references, keyed by field VA."""
    refs = {}
    for i in ins:
        if i.mnemonic=='call' and i.operands[0].type==cs.x86.X86_OP_IMM:
            assert i.imm_size==4
            refs[i.address+i.imm_offset] = (4,i.operands[0].imm)
        for op in i.operands:
            if op.type==cs.x86.X86_OP_MEM and op.mem.base==cs.x86.X86_REG_RIP:
                assert i.disp_size==4
                refs[i.address+i.disp_offset] = (9 if i.mnemonic!='lea' else 2,
                                                 i.address+i.size+op.mem.disp)
    return refs


def validate(image,name,raw,rows):
    base = p.STARTS[name]
    target = body(image,base)
    assert len(target)==2868
    caller = 0x58e0b40 if name=='large' else 0x58e06e0
    parent = body(image,caller)
    xref, = [i for i in instructions(parent,caller) if i.mnemonic=='call'
             and i.operands[0].type==cs.x86.X86_OP_IMM and i.operands[0].imm==base]
    assert xref.address==caller+0x40c
    placed, fields = place(raw,rows,base)
    assert len(raw)!=len(target) and raw!=target and placed!=target
    src = instructions(placed,base)
    dst = instructions(target,base)
    obj_refs = addresses(src)
    dst_refs = addresses(dst)
    assert obj_refs == {base+i:(k,va) for i,k,_,_,_,va in fields}
    assert len(rows)==len(obj_refs)
    # Each helper call in the normal Rust paths must bind to an observed
    # target role. Distinguish the direct grow from the target GOT call.
    def normal(edges):
        return Counter(dest for kind,dest in edges.values() if kind==4)
    wanted = normal(dst_refs)
    emitted = normal(obj_refs)
    assert wanted[p.DIRECT['count_'+name]]==2
    for role in ('orphan','detach','unparent','entry','ensure','ensure_active',
                 'remove_id','remove_waiting','waiting_row','slot_row','refresh','search',
                 'remove_level','level_drop','unlink','clone_rows','remove_active','count_'+name):
        assert wanted[p.DIRECT[role]]==emitted[p.DIRECT[role]]>0
    assert emitted[p.DIRECT['grow']]==2
    assert list(dst_refs.values()).count((9,p.GOT['grow']))==2
    for role in ('forget_client','release','_rjem_malloc','_rjem_sdallocx'):
        ref = (9,p.GOT[role])
        assert list(obj_refs.values()).count(ref)==list(dst_refs.values()).count(ref)>0
    for offset,k,_,sym,role,va in fields:
        if k==2:
            assert (2,va) in dst_refs.values()
            if role=='unwrap_text':
                assert read(image,va,43)==bytes.fromhex(sym.split(':')[1])
    # Independent decoder check for every shifted field. An absent relocation
    # cannot account for its instruction, even in an unexercised cleanup.
    for off,kind,_,_,role,va in fields:
        bad = bytearray(placed)
        bad[off] ^= 8
        altered = addresses(instructions(bad,base))
        assert altered[base+off] != (kind,va)
    assert addresses(src) != {base+i:(k,va) for i,k,_,_,_,va in fields[:-1]}
    bad_rows = [list(r) for r in rows]
    bad_rows[0][2] = -3
    try:
        place(raw,bad_rows,base)
    except AssertionError:
        pass
    else:
        raise AssertionError('wrong addend accepted')
    details = dict(va=base,end=base+len(target),file_offset=image.offset(base),
                   xref=[caller,caller+len(parent),sha(parent),xref.address,xref.bytes.hex()],
                   target=target.hex(),target_sha256=sha(target),target_references=dst_refs,
                   symbol=name,raw_sha256=sha(raw),placed=placed.hex(),placed_sha256=sha(placed),
                   rela=fields,instructions=[len(dst),len(src)],raw_equal=False,placed_equal=False,
                   byte_comparison=None,controls=dict(shifted=len(rows),missing=1,bad_addend=1))
    print(name,hex(base),'incoming',hex(xref.address),'target',len(target),'Rust',len(raw),
          'raw unequal, placed unequal, RELA',len(rows),'no alignment')
    print('raw',sha(raw),'placed',sha(placed))
    print(name,'relocation controls',len(rows),'shifted fields, omitted final field, wrong addend')
    return target,placed,details


def mutations(image,name,target,code):
    """Change the branch after active removal on each side independently."""
    result = []
    base = p.STARTS[name]
    for label,raw in [('target',target),('rust',code)]:
        ins = instructions(raw,base)
        pos, = [j for j,i in enumerate(ins) if i.mnemonic=='call' and
                i.operands[0].type==cs.x86.X86_OP_IMM and i.operands[0].imm==p.DIRECT['remove_active']]
        test, gate = ins[pos+1:pos+3]
        assert test.mnemonic=='test' and test.op_str=='al, al' and gate.mnemonic=='je'
        # Invert the short conditional in the interpreter only.
        off = gate.address-base
        assert len(gate.bytes)==2 and raw[off]==0x74
        if label=='target':
            mutant=p.Replay(image,name,b'')
            mutant.patches[gate.address]=raw[off]^1
        else:
            bad = bytearray(raw)
            bad[off] ^= 1
            mutant=p.Replay(image,name,bad)
        for active in (False,True):
            case=('flat',2,1,375,active,10,14)
            expected=p.Replay(image,name,b'').fixture(*case)
            changed=mutant.fixture(*case)
            count='count_'+name
            assert any(a[0]==count for a in changed['trace']) != active
            assert changed!=expected
            assert [a for a in changed['trace'] if a[0]!=count] == [
                a for a in expected['trace'] if a[0]!=count]
            result.append([label,off,gate.bytes.hex(),case,changed['trace']])
    print(name, 'active-set JE inversions detected',len(result),'of 4')
    # The perpetual caller's original-size rule would
    # route +0xe8 instead of +0xe0 to release. Test that hypothesis in place.
    pick = next(i for i in instructions(target,base) if i.address==base+0x8cf)
    assert pick.mnemonic=='mov' and pick.operands[1].mem.disp==0x480
    mutant = p.Replay(image,name,b'')
    field = pick.address + pick.disp_offset
    mutant.patches[field] = target[field-base] ^ 8
    case = ('flat',2,1,375,True,10,14)
    wrong = mutant.fixture(*case)
    good = p.Replay(image,name,code).fixture(*case)
    assert good['trace'][-2]==['release',3,1,375,37]
    assert wrong['trace'][-2]==['release',3,1,375,47]
    result.append(['target_quantity',field-base,pick.bytes.hex(),case,wrong['trace']])
    print(name, 'wrong slot quantity: 47, expected 37, rejected')
    return result


def encode(data):
    return (json.dumps(data,sort_keys=True,separators=(',',':'))+'\n').encode()


def run(image,objects):
    record = dict(base=BASE,sha256=SHA,rust=sha((HERE/'level.rs').read_bytes()),
                  inputs=(HERE/'inputs.sha256').read_text().splitlines(),
                  command=FLAGS+['level.rs'],linkage=links(image),records=[])
    candidates = []
    bodies = bytearray()
    path = str(HERE.relative_to(ROOT))
    for name,base in p.STARTS.items():
        raw, rows = objects[name]
        target,code,data = validate(image,name,raw,rows)
        data['results'] = differential(image,name,code)
        data['mutations'] = mutations(image,name,target,code)
        record['records'].append(data)
        candidates.append(dict(id=f'node115-re006-i3915-spot-unlink-{base:x}',target='node115',
            component='orderbook',comparison_mode='extent-mismatch',start=base,end=base+len(target),
            label=f'Spot waiting and resting unlink, {name} context (unmatched caller projection)',
            target_body_sha256=sha(target),evidence=path+'/records.json',
            source=dict(path=path+'/unplaced.bin',encoding='binary',offset=len(bodies),
                        length=len(raw),body_sha256=sha(raw)),
            source_kind='Rust 1.95.0 ThinLTO caller with projected helper interfaces',
            boundary_basis='Complete node 115 .text FDE, decoded incoming cancel call, full object STT_FUNC and paired interpreter paths'))
        bodies.extend(raw)
    for filename,blob in [('records.json',encode(record)),('unplaced.bin',bytes(bodies)),
                          ('candidates.json',json.dumps(dict(schema_version=1,windows=candidates),indent=2, sort_keys=True).encode()+b'\n')]:
        (WORK/filename).write_bytes(blob)
        print(filename,len(blob),sha(blob))


if __name__ == '__main__':
    assert len(sys.argv)==1 and platform.machine()=='x86_64' and sys.platform=='linux'
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    print(HERE.name,'#3915',BASE,'Linux x86_64')
    print('python3 -B',HERE.relative_to(ROOT)/'verify.py')
    print('Python',platform.python_version(),'Capstone',cs.__version__,'pyelftools',elftools.__version__)
    version=subprocess.check_output(['rustc','+1.95.0','-vV'],text=True)
    assert '59807616e1fa2540724bfbac14d7976d7e4a3860' in version
    print(version.strip())
    image=p.x.load_image(NODE,SHA)
    print('hl-node #115',SHA)
    print('one CPU, sequential fresh builds:',*FLAGS,'level.rs')
    for i in (1,2):
        output=build()
        for key,(raw,rows) in sorted(output.items()):
            print('build',i,key,len(raw),sha(raw),len(rows),'RELA',sha(encode(rows)))
        if i==1:
            first=output
        else:
            assert first==output
    run(image,first)
    for filename in ('records.json','unplaced.bin','candidates.json'):
        assert (WORK/filename).read_bytes()==(HERE/filename).read_bytes(),filename
    print('PASS repeated whole symbols, relocations, traces, controls and retained evidence')
