from bisect import bisect_right
from collections import Counter, defaultdict, deque
from hashlib import sha256
from pathlib import Path
import lzma
import re
import struct
import subprocess
import sys

import capstone
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

sys.path.insert(0, 'tools')
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
t = u.load_target()
print("node #115", u.SHA256)
starts = sorted(t.fdes)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
TABLES = [0x5ed748, 0x5f1880, 0x60d448, 0x6426a0, 0x643528,
          0x7bb520, 0x7c8b68, 0x7cab68, 0x91b7c0, 0x91ea50]


def read(section, a, n):
    p = t._offset(section, a)
    assert t._offset(section, a+n-1) == p+n-1
    return t.data[p:p+n]


def disp(a):
    return a+4+struct.unpack('<i', t.body(a, 4))[0]


def h(data):
    return sha256(data).hexdigest()


def reg(name):
    for family in ('ax', 'bx', 'cx', 'dx', 'di', 'si', 'bp', 'sp'):
        if name in ('e'+family, 'r'+family, family, family[0]+'l' if family[1]=='x' else family+'l',
                    family[0]+'h' if family[1]=='x' else ''):
            return 'r'+family
    return re.sub(r'^(r\d+)[dwb]$', r'\1', name)


def writes(i, register):
    return any(reg(i.reg_name(x)) == register for x in i.regs_access()[1])


def edges(i):
    if i.mnemonic.startswith(('ret', 'ud2', 'int3')):
        return
    if i.mnemonic.startswith('j'):
        if i.operands[0].type == X86_OP_IMM:
            yield i.operands[0].imm
        if i.mnemonic == 'jmp':
            return
    yield i.address+i.size


def consumer(code, ip):
    # One intraprocedural witness. Never carry a pointer over a call or a clobber.
    lea = code[ip]
    assert lea.mnemonic == 'lea' and lea.size == 7 and lea.disp_offset == 3
    base = lea.reg_name(lea.operands[0].reg)
    queue = deque([(ip+7, [])])
    seen = set()
    while queue:
        pc, path = queue.popleft()
        if pc in seen or pc not in code:
            continue
        seen.add(pc)
        ins = code[pc]
        for op in ins.operands:
            if op.type != X86_OP_MEM:
                continue
            m = op.mem
            pair = (ins.reg_name(m.base), ins.reg_name(m.index))
            if base not in pair:
                continue
            assert ins.mnemonic in ('divsd','movlpd','movsd','movq')
            assert op.size == 8 and not m.disp and all(pair)
            assert m.scale in (1,8) and (m.scale == 1 or base == pair[0])
            return ins, pair[1-pair.index(base)], m.scale, path
        if ins.mnemonic == 'call' or writes(ins, base):
            continue
        for dest in edges(ins):
            queue.append((dest, path+[pc]))
    raise AssertionError(hex(ip))


def previous(code, incoming, pc, register):
    queue = deque([pc])
    visited, defs = set(), {}
    while queue:
        dest = queue.popleft()
        if dest in visited:
            continue
        visited.add(dest)
        assert incoming[dest], hex(dest)
        for ip in incoming[dest]:
            i = code[ip]
            assert i.mnemonic != 'call', hex(ip)
            if writes(i, register):
                defs[ip] = i
            else:
                queue.append(ip)
    assert len(defs) == 1, (hex(pc), register, list(map(hex,defs)))
    return next(iter(defs.values()))


def definition(code, incoming, pc, index, scale):
    def before(pc, r):
        return previous(code, incoming, pc, r)
    i = before(pc, index)
    if scale == 1:
        assert i.mnemonic == 'shl' and i.op_str.endswith(', 3')
        sub = before(i.address, index)
        six = before(sub.address, index)
        assert sub.operands[0].size == 4 and sub.mnemonic == 'sub' and six.mnemonic == 'mov' and six.op_str.endswith(', 6')
        r = reg(sub.reg_name(sub.operands[1].reg))
        source = before(sub.address, r)
        assert source.mnemonic == 'movzx' and source.operands[1].size == 1
        assert source.operands[1].type == X86_OP_MEM
        return 'six', [source,six,sub,i]
    assert i.mnemonic == 'movzx' and i.operands[1].size == 1
    if i.operands[1].type == X86_OP_MEM:
        return hex(i.operands[1].mem.disp), [i]
    src = before(i.address, reg(i.reg_name(i.operands[1].reg)))
    assert src.mnemonic == 'sub' and src.operands[0].size == 1
    def arg(op):
        r = reg(src.reg_name(op.reg))
        ins = before(src.address,r)
        assert ins.mnemonic == 'movzx' and ins.operands[1].type == X86_OP_MEM, hex(ins.address)
        return ins
    left = arg(src.operands[0])
    right = src if src.operands[1].type == X86_OP_MEM else arg(src.operands[1])
    assert left.operands[1].size==right.operands[1].size==1
    assert left.operands[1].mem.disp == 73 and right.operands[1].mem.disp == 72, hex(src.address)
    return 'byte', [left] + ([right] if right != src else []) + [src,i]


def sites():
    totals = Counter()
    seen = {}
    loads = Counter()
    text = t.secs['.text']
    data = t.data[text['offset']:text['offset']+text['size']]
    refs = defaultdict(list)
    for m in re.finditer(rb'(?=[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])', data):
        ip = m.start()+text['address']
        a = disp(ip+3)
        if a in TABLES:
            f = starts[bisect_right(starts, ip)-1]
            refs[f].append((ip,a))
    for f, group in sorted(refs.items()):
        end = t.fdes[f]['end']
        code = {i.address:i for i in md.disasm(t.body(f,end-f), f)}
        incoming = defaultdict(list)
        for pc, i in code.items():
            for dest in edges(i):
                incoming[dest].append(pc)
        for ip,a in group:
            ins, index, scale, path = consumer(code, ip)
            kind, seq = definition(code, incoming, ins.address, index, scale)
            assert ip not in seen and lea_target(code[ip]) == a
            seen[ip] = a
            totals[a,kind] += 1
            loads[ins.address] += 1
            jumps = [hex(pc) for pc in path if code[pc].mnemonic.startswith('j')]
            print("use",hex(f),hex(end),hex(ip),code[ip].bytes.hex(),hex(a),
                  hex(ins.address),ins.mnemonic,ins.bytes.hex(),kind,
                  ','.join(f'{x.address:x}/{x.bytes.hex()}' for x in seq), ','.join(jumps) or '-')
    assert len(seen)==251 and len(refs)==154 and len(loads)==250
    assert loads[0x5961066]==2
    classes = ['0x1d','0x48','0x49','byte','six']
    for a in TABLES:
        print("table",hex(a),*[totals[a,k] for k in classes])
    assert [sum(totals[a,k] for a in TABLES) for k in classes]==[29,21,93,45,63]
    print("references",len(seen),"distinct reads",len(loads),"FDEs",len(refs))
    return seen


def lea_target(i):
    assert i.reg_name(i.operands[1].mem.base)=='rip' and i.operands[0].size==8
    return i.address+i.size+i.disp


def tables(obj, root):
    # Cross-check the independent fixture against the integrated assets crate.
    lib, = sorted((root/'release/deps').glob('node115_assets-*.o'))
    assets = u.Object(lib.read_bytes())
    def array(o, token):
        s, = [s for name,_,s,x,n in o.syms if token in o.text(name) and n==2048 and not x]
        assert not o.relocations(s) and len(o.section(s))==2048
        print("compiled",token,s,h(o.section(s)))
        return o.section(s)
    raw = array(obj,'5SCALE')
    assert raw==array(assets,'DECIMAL_DIVISORS')
    values = struct.unpack('<256d',raw)
    assert values[0]==1 and all(x*10==y for x,y in zip(values,values[1:]))
    different = [j for j,v in enumerate(values) if v!=float(10**j)]
    assert different[0]==25 and len(different)==195
    print("once-rounded differences",len(different))
    for j in (0,6,7,24,25,255):
        print("index",j,values[j].hex(),float(10**j).hex())
    assert [m.start() for m in re.finditer(re.escape(raw),t.data)]==TABLES
    audit = Path('research/work-items/RE-002-node115-data-objects/objects.tsv.xz')
    with lzma.open(audit,'rt') as rows:
        records = {int(a,16):rest for a,*rest in (s.rstrip().split('\t') for s in rows)}
    for a in TABLES:
        assert records[a][:3]==['200','powers of ten, f64','0']
        assert records[a+200]==['1848','binary data, not referenced','0','(no reference found)']
        assert read('.rodata',a,len(raw))==raw!=read('.rodata',a+8,len(raw))
        for k in (0,199,200,2047):
            damaged = bytearray(read('.rodata',a,len(raw)))
            damaged[k] ^= 1
            assert damaged!=raw
        print("audit",hex(a),hex(a+200),hex(a+2048),records[a][-1])
    print("rodata",len(TABLES)*len(raw),"formerly unreferenced tails",len(TABLES)*1848)
    return raw


def core_object():
    lib = Path(subprocess.check_output(['rustc','+1.95.0','--print','target-libdir'],text=True).strip())
    core, = sorted(lib.glob('libcore-*.rlib'))
    _,member = subprocess.check_output(['ar','t',core],text=True).splitlines()
    data = subprocess.check_output(['ar','p',core,member])
    print("core",member,h(data))
    return u.Object(data)


TARGETS = {
    'one_perp': [0x50bea90], 'one_spot': [0x50be9e0],
    'perp_size': [0x50beb30], 'spot_size': [0x269d6a0,0x50bebc0,0x57cdae0],
    'two_perp': [0x22f5c80,0x50e9be0], 'two_spot': [0x22f5de0,0x50e9d40],
}
HELPERS = {
    0x64df830: (0x1680c10,'option13unwrap_failed'),
    0x64df620: (0x1680cbf,'panic_bounds_check'),
    0x64df848: (0x1681e40,'panic_const_sub_overflow'),
    0x64df730: (0x1680e60,'panicking5panic'),
    0x64df6b8: (0x1680e80,'panicking9panic_fmt'),
    0x64e0a98: (0x1689420,'impyNtB9_7Display3fmt'),
}
OUTER = {
    0x64dfa00: (0x167e9d0,'pad_integral'),
    0x64e1f30: (0x5c826c0,'rust_begin_unwind'),
}
LOC = {
    0x6476678: ('spot',590,25), 0x64768d8: ('spot',119,33),
    0x6476a30: ('spot',1055,9), 0x64768a8: ('perp',163,38), 0x6478258: ('perp',287,28),
}
choice = {0x22f5c80:0x5ed748,0x22f5de0:0x5ed748,0x269d6a0:0x60d448}


def slot(a):
    assert read('.got' if a in HELPERS or a in OUTER else '.data.rel.ro',a,8)==bytes(8)
    return int(t.slots[a],16)


def location(o, sec, a):
    prefix,line,col = LOC[a]
    data = read('.data.rel.ro',a,24)
    n,l,c = struct.unpack_from('<QII',data,8)
    assert (l,c)==(line,col)
    assert read('.rodata',slot(a),n)==f'l1/src/{prefix}_meta.rs'.encode()
    b = o.section(sec)
    assert len(b)==24 and b!=data
    (k,(kind,i,add)), = o.relocations(sec).items()
    assert (k,kind,add)==(0,1,0)
    _,_,s,y,_ = o.syms[i]
    size,sl,sc = struct.unpack_from('<QII',b,8)
    assert o.section(s)[y:y+size].endswith(b'units.rs')
    print("location",hex(a),hex(slot(a)),data.hex(),prefix,l,c,"units.rs",sl,sc)


def compare(o,s,f,name):
    src = o.section(s)
    n = len(src)
    assert t.fdes[f]['end']==f+n
    raw = t.body(f,n)
    masks = [(k,4) for k in o.relocations(s)]
    assert all(0<k<=n-4 for k,_ in masks)
    assert masks == sorted(masks) and len({j for k,_ in masks for j in range(k,k+4)})==4*len(masks)
    assert u.same_code(src,masks,raw) and raw!=src
    assert not u.same_code(src,masks,raw[:-1])
    assert not u.same_code(src,masks,bytes([raw[0]^1])+raw[1:])
    frame = t.frame(f)
    other = o.frame(s,0)
    diff = u.differences(frame,other)
    if diff:
        assert diff==['cfa'] and frame['cfa'].rstrip(b'\0')==other['cfa'].rstrip(b'\0')
        print("cfa",hex(f),frame['cfa'].hex(),other['cfa'].hex())
    count = sum(x==y for x,y in zip(src,raw))
    print("body",name,hex(f),hex(frame['fde']),n,count,n-4*len(masks),h(src),h(raw))
    return n,count,n-4*len(masks)


def verify(root):
    o = u.Object((root/'units.o').read_bytes())
    core = core_object()
    raw = tables(o,root)
    refs = sites()
    selected = []
    for names,s,x,n in o.functions():
        name, = [key for key in TARGETS if key in names[0]]
        assert x==0 and n==len(o.section(s))
        masks = [(k,4) for k in o.relocations(s)]
        hits = [f for f in starts if t.fdes[f]['end']==f+n and
                u.same_code(o.section(s),masks,t.body(f,n))]
        assert hits==TARGETS[name]
        selected.extend((o,s,f,name) for f in hits)
    assert len(selected)==10
    helpers = {}
    for _,(f,token) in HELPERS.items():
        (name,s), = [(names[0],s) for names,s,x,n in core.functions()
                     if names[0].endswith(token) and not x and n==len(core.section(s))]
        helpers[f] = name
        selected.append((core,s,f,token))
    assert len({f for _,_,f,_ in selected})==16
    totals = defaultdict(list)
    locations, used, objects = {}, set(), {}
    for obj,s,f,name in selected:
        group = 'core' if obj is core else 'assets'
        totals[group].append(compare(obj,s,f,name))
        for k,(kind,i,add) in sorted(obj.relocations(s).items()):
            assert kind in (2,9) and add==-4
            a = disp(f+k)
            sym = obj.symbol(i)
            print("field",hex(f),k,kind,add,t.body(f+k,4).hex(),hex(a),sym)
            if kind==9:
                dest,token = (HELPERS|OUTER)[a]
                assert slot(a)==dest and sym.endswith(token) and dest in t.fdes
                if a in HELPERS:
                    assert helpers[dest]==sym
                used.add(a)
                print("got",hex(a),hex(dest))
                continue
            _,_,sec,x,n = obj.syms[i]
            data = obj.section(sec)
            if a in LOC:
                assert obj is o and x==0
                location(obj,sec,a)
                assert locations.setdefault(a,sec)==sec
            elif a in TABLES:
                assert data==raw and x==0 and refs[f+k-3]==a==choice.get(f,0x91b7c0)
                # A field redirected to a twin still matches contents but fails the xref.
                twin = TABLES[(TABLES.index(a)+1)%len(TABLES)]
                bad = bytearray(t.body(f,len(obj.section(s))))
                struct.pack_into('<i',bad,k,twin-(f+k+4))
                assert u.same_code(obj.section(s),[(j,4) for j in obj.relocations(s)],bad)
                alt = next(md.disasm(bytes(bad[k-3:k+4]),f+k-3))
                assert read('.rodata',twin,2048)==raw and lea_target(alt)==twin!=choice.get(f,0x91b7c0)
            else:
                if obj is o:
                    assert a in (0x451210,0x450170)
                    n = 16
                elif not n:
                    n = len(data)-x
                assert n>0 and data[x:x+n]==read('.rodata',a,n)
                objects[a] = n
                print("literal",hex(a),n,h(data[x:x+n]))
    assert set(locations)==set(LOC) and len(set(locations.values()))==5
    assert used==HELPERS.keys()|OUTER.keys()
    for group,rows in totals.items():
        print("summary",group,len(rows),*map(sum,zip(*rows)))
    print("other literals",len(objects),sum(objects.values()))
    print("controls: once-rounded, +8, table bits 0/199/200/2047 (byte offsets), body flip, truncation, twin redirect PASS")


verify(Path(sys.argv[1]))
