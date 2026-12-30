"""Trace single-message tracing events into the dispatcher and compare their literals."""
from collections import Counter, defaultdict, deque
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import struct
import sys

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM, X86_REG_RIP, X86_REG_RSP
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import fde_extents

if not __debug__:
    raise RuntimeError("assertions required")

node = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(node).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node #115", digest)
secs = {s["name"]: s for s in sections(node)}
ends = {f["start"]: f["end"] for f in fde_extents(node)[1]}
dr = ".data.rel.ro"


def read(name, va, n):
    sec = secs[name]
    delta = va-sec["address"]
    assert 0 <= delta <= sec["size"]-n
    i = sec["offset"]+delta
    return node[i:i+n]


rela = secs[".rela.dyn"]
entries = list(struct.iter_unpack("<QQq", read(".rela.dyn", rela["address"], rela["size"])))
ptr = {s: d for s, k, d in entries if k == 8}


root = Path("research/work-items/RE-002-i3929-elf-tracing-paths")
sys.path.insert(0, str(root))
from paths import canonical

def number(va):
    return struct.unpack("<Q", read(dr,va,8))[0]


rows = (root/"offline.log").read_text(encoding="utf-8").split("xref_offsets:bytes\n")[1].split("registration ")[0]
refs = defaultdict(dict)
expected = set()
for row in rows.strip().splitlines():
    a,end,_,_,m,c,g,_,items = row.split()
    a,end,m,c = (int(x,16) for x in (a,end,m,c))
    assert ends[a] == end and ptr[c] == m and ptr[m+64] == c
    if number(m+56) != 1:
        continue
    field = ptr[m+48]
    if read(".rodata",ptr[field],number(field+8)) != b"message":
        continue
    expected.add((a,c))
    for item in items.split(","):
        off, raw = item.split(":")
        ip = a+int(off,16)
        raw = bytes.fromhex(raw)
        assert read(".text",ip,len(raw)) == raw
        dest = ip+len(raw)+struct.unpack("<i",raw[-4:])[0]
        if g == "0":
            assert dest in (c,c+8,c+16)
        else:
            assert dest == int(g,16) and ptr[dest] == c
        refs[a][ip] = c

hits = defaultdict(dict)
joins = set()
for row in (root.parent/"RE-002-i3929-elf-tracing-value/offline.log").read_text(encoding="utf-8").splitlines():
    if row.startswith("join "):
        _,a,j,t,c,*_ = row.split()
        joins.add(tuple(int(x,16) for x in (a,j,c)))
    if row.startswith("xref "):
        _,a,j,code,op,t = row.split()
        a,j,t = (int(x,16) for x in (a,j,t))
        assert read(".text",j,len(code)//2).hex() == code
        assert read(dr,t,32) == struct.pack("<4Q",0,16,8,0) and ptr[t+24] == 0x5d00090
        hits[a][j] = t
print("expected",len(expected))

md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
detail = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
detail.detail = True

def decode(ip):
    ins, = detail.disasm(read(".text",ip,15),ip,count=1)
    return ins


def graph(f):
    pred = defaultdict(list)
    code = {}
    end = f
    for ip,n,m,o in md.disasm_lite(read(".text",f,ends[f]-f),f):
        end = ip+n
        code[ip] = (end,m,o)
        if m.startswith("j") and o.startswith("0x"):
            pred[int(o,16)].append(ip)
        if m not in ("jmp","ret","ud2","int3"):
            pred[end].append(ip)
    assert end == ends[f]
    return code,pred


def prefixes(ip, path):
    end,m,o = code[ip]
    if len(path)>64 or ip in path or m in ("call","push","pop","ret"):
        return
    path = (ip,)+path
    if m == "mov" and o.endswith(" + 0x38]") and "qword ptr [" in o:
        for x in pred[ip]:
            yield (x,)+path
        return
    for x in pred[ip]:
        yield from prefixes(x,path)


def origin(ip,reg):
    # Follow a live callee-saved base through the enabled check.
    q = deque([(ip,reg,())])
    seen = set()
    while q:
        ip,r,p = q.popleft()
        if (ip,r) in seen or len(p)>64:
            continue
        seen.add((ip,r))
        for x in pred[ip]:
            i = decode(x)
            if i.mnemonic == "call" and r not in ("rbx","rbp","r12","r13","r14","r15"):
                continue
            path = (x,)+p
            if r not in {canonical(i.reg_name(j)) for j in i.regs_access()[1]}:
                q.append((x,r,path))
            elif i.mnemonic == "mov" and i.operands[0].type == X86_OP_REG:
                dst,src = i.operands
                if i.reg_name(dst.reg) != r or dst.size != 8:
                    continue
                if src.type == X86_OP_REG:
                    q.append((x,i.reg_name(src.reg),path))
                elif (x in refs[f] and src.type == X86_OP_MEM and src.mem.base == X86_REG_RIP
                      and ptr.get(x+i.size+src.mem.disp) == refs[f][x]):
                    yield refs[f][x],path


def source(x,read_length):
    i = decode(x)
    length = decode(read_length).operands[1]
    if (i.mnemonic != "mov" or i.operands[0].type != X86_OP_REG
            or i.operands[0].size != 8 or length.mem.index
            or length.mem.base != i.operands[0].reg):
        return
    src = i.operands[1]
    if src.type != X86_OP_MEM or src.mem.index:
        return
    if src.mem.base == X86_REG_RIP:
        c = x+i.size+src.mem.disp
        if refs[f].get(x) == c:
            yield c,()
    elif src.mem.disp == 0:
        yield from origin(x,i.reg_name(src.mem.base))


def suffix(j):
    path = []
    ip = j
    while ip in code and len(path)<60:
        end,m,o = code[ip]
        path.append(ip)
        if m == "call":
            return tuple(path) if o == "0x5d004c0" else ()
        ip = int(o,16) if m == "jmp" and o.startswith("0x") else end
    return ()


events = {}
ambiguous = set()

for f in sorted(refs):
    code,pred = graph(f)
    for j,t in hits[f].items():
        post = suffix(j)
        if not post:
            continue
        for pre in prefixes(j,()):
            origins = list(source(*pre[:2]))
            if len(set(c for c,_ in origins)) != 1:
                ambiguous.update((f,c) for c,_ in origins)
                continue
            for c,base in origins:
                path = pre[:-1]+post
                assert (f,c) in expected
                events.setdefault((f,c), (j,t,base,path))

SP = -0x1000000

def field_address(ip,reg,prefix):
    # A register may already point at the stack field before the metadata load.
    q = deque([(ip,())])
    seen = set()
    while q:
        here,path = q.popleft()
        if here in seen or len(path) > 192:
            continue
        seen.add(here)
        for x in pred[here]:
            if len(path)<len(prefix) and x != prefix[-1-len(path)]:
                continue
            i = decode(x)
            if i.mnemonic == "call":
                if reg not in ("rbx","rbp","r12","r13","r14","r15"):
                    continue
            else:
                writes = {canonical(i.reg_name(j)) for j in i.regs_access()[1]}
                if "rsp" in writes:
                    continue
                if reg in writes:
                    if i.mnemonic in ("lea","mov") and i.reg_name(i.operands[0].reg) == reg:
                        src = i.operands[1]
                        if i.mnemonic == "mov" and src.type==X86_OP_REG and src.reg==X86_REG_RSP:
                            return SP,(x,)+path
                        if (i.mnemonic == "lea" and src.mem.base==X86_REG_RSP
                                and not src.mem.index):
                            return SP+src.mem.disp,(x,)+path
                    continue
            q.append((x,(x,)+path))
    return None,()


def argument(path,c,t,base):
    m = ptr[c]
    regs = {code[path[0]][2].split(",")[0]:m, "rsp":SP}
    stack = {}
    prior = {}
    extra = ()
    for ip in path[1:-1]:
        i = decode(ip)
        op = i.mnemonic
        if op in ("test","cmp","jmp","je","jne","jbe"):
            continue
        if op in ("add","xor","movzx","cmovne","cmovg","imul") and i.operands[0].type == X86_OP_REG:
            assert len(i.operands)>=2
            reg = canonical(i.reg_name(i.operands[0].reg))
            assert reg != "rsp"
            regs[reg] = None
            continue
        if op not in ("mov","lea","movups","movdqu","movupd"):
            return op
        d,s = i.operands
        def addr(o):
            mem = o.mem
            if mem.index or mem.segment:
                return None
            if mem.base == X86_REG_RIP:
                return ip+i.size+mem.disp
            base = regs.get(i.reg_name(mem.base))
            return None if base is None else base+mem.disp
        if d.type == X86_OP_MEM:
            if d.mem.base != X86_REG_RSP or addr(d) is None:
                return "store"
            first = addr(d)
            for k in range(first-first%8,first+d.size,8):
                prior.pop(k,None)
                stack.pop(k,None)
            if d.size<8:
                continue
        if s.type == X86_OP_IMM:
            v = s.imm
        elif s.type == X86_OP_REG:
            name = i.reg_name(s.reg)
            v = regs.get(name)
            if name not in regs and d.type == X86_OP_MEM:
                prior[addr(d)] = name
        elif op == "lea":
            v = addr(s)
        else:
            a = addr(s)
            if a is None:
                v = None
            elif a in (m+48,m+56,m+64):
                assert (s.size==16 and a==m+64) or s.size==8
                v = (ptr[m+64],ptr[m+72]) if s.size==16 else ptr.get(a,number(a))
            else:
                v = ptr.get(a)
        if d.type == X86_OP_REG:
            r = i.reg_name(d.reg)
            if d.size<8:
                assert canonical(r) != "rsp"
                regs[canonical(r)] = None
                continue
            if d.size not in (8,16) or r=="rsp":
                return "register"
            regs[r] = v
        else:
            if d.mem.base != X86_REG_RSP or d.size not in (8,16):
                return "store"
            a = addr(d)
            assert a%8==0
            if d.size == 16:
                stack[a],stack[a+8] = v or (None,None)
            else:
                stack[a] = v
    def resolve(a):
        nonlocal extra
        if a in prior:
            v,p = field_address(path[0],prior[a],max((extra,base),key=len))
            if len(p) > len(extra):
                extra = p
            return v
        return stack.get(a)

    e = regs.get("rdi")
    if e is None and code[path[-2]][2].startswith("rdi, r"):
        r = code[path[-2]][2][5:]
        if r not in regs:
            e,extra = field_address(path[0],r,base)
    if e is None or stack.get(e)!=1 or stack.get(e+24)!=m:
        return "event"
    vs = resolve(e+16)
    if vs is None or stack.get(vs+8)!=1 or stack.get(vs+16)!=m+48:
        return "value set"
    entry = resolve(vs)
    if entry is None or stack.get(entry+16)!=t:
        return "table"
    msg = resolve(entry+8)
    if msg is None or not stack.get(msg) or not stack.get(msg+8):
        return "message"
    field = resolve(entry)
    ok = [ptr[m+48],1,c,ptr[m+72],0]
    if field is None or [stack.get(field+k*8) for k in range(5)] != ok:
        return "field"
    return (stack[msg],stack[msg+8],e,vs,entry,field,msg,extra)

success={}
bad=Counter()
last = None
for (f,c),(j,t,base,path) in events.items():
    if last != f:
        code,pred = graph(f)
        last = f
    result=argument(path,c,t,base)
    if isinstance(result,str):
        bad[result]+=1
        assert (f,j,c) not in joins
    else:
        prefix = max((base,result[-1]),key=len)
        full = prefix + path
        assert all(y in pred[z] for y,z in zip(full,full[1:]))
        if (f,j,c) in joins:
            assert argument(path,c,t+8,base) == "table"
            assert argument(path[:-2]+path[-1:],c,t,base) == "event"
        success[f,c]=result
print(len(success),bad)
print(Counter("stack" if v[1]<0 else "static" for v in success.values()))

def template(data):
    # Limited to the format tags seen in these single-message events.
    i = 0
    while i < len(data):
        tag = data[i]
        i += 1
        if tag == 0:
            return data[:i]
        if tag < 128:
            data[i:i+tag].decode("utf-8")
            i += tag
        elif tag in (0xc0,0xc1,0xc5):
            i += {0xc0:0,0xc1:4,0xc5:6}[tag]
        else:
            raise ValueError(hex(tag))
    return None


def object_paths(directory,fork,thin,builds):
    for crate,folder,name in [
            ("h2","h2","h2"),("hyper","h2","hyper"),("alloy-trie","alloy-trie","alloy_trie"),
            ("jsonrpsee-core","jsonrpsee-itoa","jsonrpsee_core")]:
        p, = (directory/folder/"release/deps").glob(name+"-*.o")
        yield crate,p
    yield "z_forks",fork/"target/release/deps/hyper.o"
    for directory,name,label in [
            (thin,"hl_hf_probe","client"),
            (builds/"hyper-fork-tracing-log","hl_hf_probe","client"),
            (builds/"h2-tracing-log","hl_h2_probe","server"),
            (builds/"alloy-trie","hl_at_probe","alloy-trie"),
            (builds/"jsonrpsee-itoa","hl_jritoa_probe","jsonrpsee-core")]:
        files = sorted((directory/"release/deps").glob(name+"-*.rcgu.o"))
        found = 0
        for p in files:
            with p.open("rb") as stream:
                if stream.read(4) != b"\x7fELF":
                    continue
            found += 1
            yield label,p
        assert found


def tagged_store(code, off, raw):
    # LEA operand ends at off+4. Require a store of this address and
    # the tagged byte length in the next word of the same stack object.
    it = detail.disasm(code[off-3:off+40],off-3)
    lea = next(it)
    assert lea.mnemonic == "lea" and lea.size == 7
    addr = next(it,None)
    length = next(it,None)
    if not addr or not length or (addr.mnemonic,length.mnemonic)!=("mov","mov"):
        return False
    a,v = addr.operands
    b,n = length.operands
    return (a.type == b.type == X86_OP_MEM and a.size == b.size == 8
            and a.mem.base == b.mem.base == X86_REG_RSP
            and a.mem.index == b.mem.index == 0 and b.mem.disp == a.mem.disp+8
            and v.type == X86_OP_REG and v.reg == lea.operands[0].reg
            and n.type == X86_OP_IMM and n.imm == 2*len(raw)+1)


def candidates(p,needles):
    # Require a real PC32 reference from compiled executable code to the
    # first byte. Use the object symbol and addend, never a target address.
    content = p.read_bytes()
    obj = ELFFile(BytesIO(content))
    sections = list(obj.iter_sections())
    syms = obj.get_section_by_name(".symtab")
    pool = {i:s.data() for i,s in enumerate(sections)
            if s.name.startswith(".rodata") and s["sh_flags"]&2 and s.data_size}
    starts = defaultdict(list)
    fields = defaultdict(list)
    relocated = {s["sh_info"] for s in sections if s["sh_type"] in ("SHT_RELA","SHT_REL")}
    for ix,sec in enumerate(sections):
        if not sec.name.startswith(".rela.text"):
            continue
        code = sections[sec["sh_info"]]
        assert code["sh_flags"]&4
        text = code.data()
        for off,info,h in struct.iter_unpack("<QQq",sec.data()):
            fields[sec["sh_info"]].append((off,info&0xffffffff,h))
            if info & 0xffffffff != 2:
                continue
            sym = syms.get_symbol(info>>32)
            dest = sym["st_shndx"]
            if (dest in pool and 3<=off<=len(text)-4 and text[off-3] in (0x48,0x4c)
                    and text[off-2]==0x8d and text[off-1]&0xc7==5):
                starts[dest].append((sym["st_value"]+h+4,sec["sh_info"],off))
    for index,refs_to_section in starts.items():
        data = pool[index]
        for start,code_index,off in refs_to_section:
            if not 0<=start<len(data):
                continue
            for raw,static in needles.get(data[start],()):
                if not data.startswith(raw,start):
                    continue
                assert index not in relocated
                code = sections[code_index].data()
                if static and not tagged_store(code,off,raw):
                    continue
                changed = bytes([raw[0]^1])+raw[1:]
                assert not data.startswith(changed,start)
                if static:
                    assert not tagged_store(code,off,raw[:-1])
                samples[p.name,code_index] = (code,fields[code_index])
                yield (raw,static),(p.name,code_index,off,index,start,len(data),
                                    code[off-3:off+(24 if static else 4)].hex())


def aligned(literals,matches):
    # Reuse registered extents and raw object digests. Each hit also
    # requires the same literal operand in the path from C to dispatch.
    import json
    known = {}
    for k in ("h2-tracing-log","alloy-trie","jsonrpsee-itoa","hyper-fork-tracing-log"):
        report = root.parent/("RE-002-i3929-"+k+"-census")/"census.json"
        for r in json.loads(report.read_bytes())["records"]:
            if r["relocation_qualified"]:
                known[r["start"]] = r
    linked = set()
    hit = set()
    checked = set()
    for (f,c),(crate,a,raw) in literals.items():
        if f not in known:
            continue
        r = known[f]
        j,t,base,path = events[f,c]
        offsets = set()
        for ip in path:
            i = decode(ip)
            if i.mnemonic != "lea":
                continue
            mem = i.operands[1].mem
            if mem.base == X86_REG_RIP and ip+i.size+mem.disp == a:
                offsets.add(ip+i.disp_offset-f)
        for loc in choices(matches,crate,raw):
            name,index,off = loc[:3]
            if off not in offsets:
                continue
            code,fields = samples[name,index]
            if sha256(code).hexdigest() != r["source_body_sha256"]:
                continue
            assert f+len(code)==ends[f]==r["end"]
            assert fields == [(v["offset"],v["kind"],v["addend"]) for v in r["relocations"]]
            assert all(v["width"]==4 and v["kind"] in (2,4,9,41,42) for v in r["relocations"])
            assert (off,2) in {(o,k) for o,k,h in fields}
            if f not in checked:
                original = read(".text",f,len(code))
                mask = {i for o,k,h in fields for i in range(o,o+4)}
                assert len(mask)==4*len(fields)
                different = {i for i,(x,y) in enumerate(zip(original,code)) if x!=y}
                assert different and different <= mask
                assert len(code)-len(different)==r["raw_equal_bytes"]
                assert 0 not in mask and original[0]==code[0] and (original[0]^1)!=code[0]
                print("body",hex(f),len(code),len(code)-len(different),len(code)-len(mask),
                      r["id"],r["source_body_sha256"],name,index)
                checked.add(f)
            print("bound",hex(f),hex(c),hex(a),name,index,off,*loc[3:6])
            linked.update(range(a,a+len(raw[0])))
            hit.add((f,c))
            break
    for f,c in sorted(set(literals)-hit):
        if f in known:
            print("unaligned",hex(f),hex(c),known[f]["id"])
    assert (len(hit),len(linked),len(checked)) == (316,8135,136)
    print("source hashes",len({known[f]["source_body_sha256"] for f in checked}),
          "joins",sum((f,c) in hit for f,j,c in joins))
    print("aligned",len(hit),"paths of",sum(f in known for f,c in literals),
          "unique bytes",len(linked),"FDEs",len(checked),
          "length",sum(known[f]["bytes"] for f in checked),
          "raw",sum(known[f]["raw_equal_bytes"] for f in checked),
          "unmasked",sum(known[f]["bytes"]-4*len(known[f]["relocations"]) for f in checked))


samples = {}


def choices(matches,crate,raw):
    where = matches[crate,raw].copy()
    if crate in ("z_forks","h2"):
        where.extend(matches["client",raw])
    if crate in ("hyper","h2"):
        where.extend(matches["server",raw])
    return where


def main():
    assert len(joins)==22 and joins <= {(f,events[f,c][0],c) for f,c in success}
    assert len({events[k][0] for k in success}) == len(success)-11
    literals = {}
    needles = defaultdict(lambda:defaultdict(set))
    for (f,c),(a,b,*_) in sorted(success.items()):
        m = ptr[c]
        file = read(".rodata",ptr[m+96],number(m+104)).decode()
        crate = file.split("z_vendor/")[-1].split("/")[0]
        if b < 0:
            raw = template(read(".rodata",a,1024))
            assert raw and template(raw[:-1]) is None
        else:
            assert b%2 and b<2000
            raw = read(".rodata",a,b>>1)
            raw.decode("utf-8")
        assert raw
        literals[f,c] = (crate,a,(raw,b>=0))
        needles[crate][raw[0]].add((raw,b>=0))
        if crate in ("z_forks","h2"):
            needles["client"][raw[0]].add((raw,b>=0))
        if crate in ("hyper","h2"):
            needles["server"][raw[0]].add((raw,b>=0))
    matches = defaultdict(list)
    for crate,p in object_paths(*map(Path,sys.argv[1:])):
        for raw,where in candidates(p,needles[crate]):
            matches[crate,raw].append(where)
    print("FDE C M load table dispatch RSP+event vs entry field msg literal payload meta_path field_path")
    covered = set()
    for (f,c),(crate,a,raw) in literals.items():
        j,t,base,path = events[f,c]
        _,b,e,vs,entry,field,msg,extra = success[f,c]
        disp = path[-1]
        record = (f,c,ptr[c],j,t,disp,e-SP,vs-SP,entry-SP,field-SP,msg-SP,a,b if b>=0 else b-SP)
        def steps(p):
            return ",".join(f"{i-f:x}" for i in p) or "-"
        print("join" if (f,j,c) in joins else "event",*(f"{x:x}" for x in record),
              steps(base+path),steps(extra))
        if (f,j,c) in joins:
            print("bytes",hex(j),hex(c),b"".join(decode(ip).bytes for ip in path).hex())
        covered.add((crate,a,raw))
    counts = Counter()
    addresses = set()
    compared = set()
    for crate,a,raw in sorted(covered):
        where = choices(matches,crate,raw)
        counts[crate,bool(where)] += 1
        raw,static = raw
        addresses.update(range(a,a+len(raw)))
        if where:
            compared.update(range(a,a+len(raw)))
        print("literal",crate,hex(a),raw.hex(),len(where),*(where[0] if where else ["-"]))
    for f,c in sorted(expected-success.keys()):
        print("open",hex(f),hex(c),"path" if (f,c) not in events else "argument")
    aligned(literals,matches)
    print("ambiguous origins",len(ambiguous),"unresolved",len(ambiguous-success.keys()))
    print("sources",len(events),"events",len(success),"FDEs",len({f for f,c in success}),
          "tables",len({events[k][1] for k in success}),"callsites",len({c for f,c in success}))
    assert len(success)==861 and len(covered)==522 and len(addresses)==17454
    assert addresses == compared and all(ok for (_,ok) in counts)
    print("literal groups",len(covered),"bytes",len(addresses),"matched bytes",len(compared))
    print("groups",sorted(counts.items()))
    print("controls passed: truncated templates, changed byte, wrong tagged length, wrong table and removed RDI setup at joins")


main()
