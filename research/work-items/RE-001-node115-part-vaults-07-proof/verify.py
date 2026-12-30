"""Static reader, dispatch and exception metadata comparison. Run from repo root."""
from pathlib import Path
from struct import unpack_from, iter_unpack
from hashlib import sha256
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

if not __debug__:
    raise RuntimeError("assertions required")


def one(items):
    item, = items
    return item


def i32(data, offset):
    return unpack_from("<i", data, offset)[0]


def section(elf, name):
    return elf.get_section_by_name(name).data()


def unique(haystack, needle):
    assert haystack.count(needle) == 1
    return haystack.index(needle)


def compare(label, source, target, fields):
    # (offset, predicted signed word), no substitution in either input
    assert len(source) == len(target)
    covered = set()
    for off, word in fields:
        assert off >= 0 and not covered.intersection(range(off, off+4))
        assert i32(target, off) == word
        covered.update(range(off, off+4))
    diff = [k for k, (x, y) in enumerate(zip(source, target)) if x != y]
    assert set(diff) <= covered
    print(label, len(source), "raw_diff", diff, "placed_diff 0", "object", source.hex(),
          "target", target.hex(), "predicted", fields, flush=True)


def reject(name, check):
    try:
        check()
    except AssertionError:
        print("rejected", name, flush=True)
        return
    raise ValueError(name)


def flip(data, off):
    return data[:off] + bytes([data[off] ^ 1]) + data[off+1:]


node = Path("artifacts/node/115/hl-node")
digest = sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, flush=True)
elf = ELFFile(node.open("rb"))
obj = ELFFile(one(Path("work/v7/release/deps").glob("seqmap*alt_state*cgu.00*.o")).open("rb"))
lib = ELFFile(open("work/v7/lib.o", "rb"))
sym = obj.get_section_by_name(".symtab")
func = one(s for s in sym.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
           and "any_inner" in s.name and "SubAccountTracker" in s.name and s["st_size"] == 8286)
idx = func["st_shndx"]
body = obj.get_section(idx).data()
assert func["st_value"] == 0 and len(body) == 8286
print("reader", func.name, sha256(body).hexdigest(), flush=True)
text = section(elf, ".text")
base = elf.get_section_by_name(".text")["sh_addr"]
va = 0x18c1e80
raw = text[va-base:va-base+len(body)]
rels = list(obj.get_section_by_name(".rela.text."+func.name).iter_relocations())
mask = {r["r_offset"]+k for r in rels for k in range(4)}
diff = {i for i, (x,y) in enumerate(zip(body,raw)) if x != y}
assert all(r["r_info_type"] in (2,4,9) for r in rels)
assert len(mask) == 4*len(rels) == 444 and len(diff) == 424 and diff <= mask
print("reader raw", len(body)-len(diff), "of", len(body), "outside RELA", len(body)-len(mask),
      "equal, fields", [(hex(r["r_offset"]),r["r_info_type"],r["r_addend"]) for r in rels], flush=True)
cs = Cs(CS_ARCH_X86, CS_MODE_64)


def decode(addr, data):
    ins = {i.address-addr:i for i in cs.disasm(data, addr)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


ins = decode(va, raw)
eh = section(elf, ".eh_frame")
eb = elf.get_section_by_name(".eh_frame")["sh_addr"]


def bounds(fde):
    off = fde-eb
    return fde+8+i32(eh,off+8), i32(eh,off+12)


# One adjacent pair brackets this reader's frame and LSDA independently.
prev, following = 0x10944e4, 0x109457c
assert bounds(prev) == (0x18c1790,1769) and bounds(following) == (0x18c3ee0,1769)
fde = prev+4+i32(eh,prev-eb)
assert bounds(fde) == (va,len(body))
cie = prev+4-i32(eh,prev-eb+4)
assert cie == following+4-i32(eh,following-eb+4)
print("frame",hex(fde),"cie",hex(cie),"reader",hex(va),hex(va+len(body)), flush=True)

# Find the same local matcher in the assigned crate and in the derived reader.
local = one(s for s in lib.get_section_by_name(".symtab").iter_symbols()
            if "sub_account_tracker" in s.name and "local_bytes_rmp" in s.name
            and s["st_info"]["type"] == "STT_FUNC")
matcher = lib.get_section(local["st_shndx"]).data()
assert len(matcher) == local["st_size"] == 363
matches = set()
pos = text.find(matcher)
while pos != -1:
    matches.add(base+pos)
    pos = text.find(matcher,pos+1)
assert len(matches) == 3
print("standalone local_bytes_rmp",matcher.hex(), "hits",sorted(map(hex,matches)), flush=True)
used = set()
for peer, pf in [(0x318db60,0x11d5b8c),(0x4c0b3f0,0x12e8a54)]:
    assert bounds(pf) == (peer,8461)
    calls = [(i.address, i.address+5+i32(i.bytes,1))
             for i in decode(peer,text[peer-base:peer-base+8461]).values()
             if i.bytes[0] == 0xe8 and i.address+5+i32(i.bytes,1) in matches]
    assert len(calls) == 2
    used.add(one({dest for _,dest in calls}))
    print("peer", [(hex(a),hex(b)) for a,b in calls], flush=True)
helper = one(matches-used)
assert bounds(0xcd7214) == (helper,len(matcher))

# All switch words have the form S+A-P. Infer the section base by
# searching for the first predicted word at its own candidate address.
ro = elf.get_section_by_name(".rodata")
tab = obj.get_section_by_name(".rela.rodata."+func.name)
words = list(tab.iter_relocations())
assert len(words) == 468
for n,r in enumerate(words):
    assert r["r_offset"] == n*4 and r["r_info_type"] == 2
    assert sym.get_symbol(r["r_info_sym"])["st_shndx"] == idx
expected = [va+r["r_addend"]-r["r_offset"] for r in words]
data = ro.data()
table = one(ro["sh_addr"]+k for k in range(0,len(data)-1871,4)
            if i32(data,k)+ro["sh_addr"]+k == expected[0]
            and all(i32(data,k+4*j)+ro["sh_addr"]+k == a for j,a in enumerate(expected)))
selected = []
for r in rels:
    dest = sym.get_symbol(r["r_info_sym"])["st_shndx"]
    if not isinstance(dest,int):
        continue
    sec = obj.get_section(dest)
    if dest == tab["sh_info"]:
        assert r["r_info_type"] == 2
        assert sym.get_symbol(r["r_info_sym"])["st_value"] == 0
        selected.append((r,table,"lea"))
    elif "SubAccountTracker" in sec.name and "visit_bytes" in sec.name and "FieldVisitor" in sec.name:
        assert sec.data() == matcher and r["r_info_type"] == 4
        assert sym.get_symbol(r["r_info_sym"])["st_value"] == 0 and r["r_addend"] == -4
        print("helper section",sec.name, flush=True)
        selected.append((r,helper,"call"))
assert len(selected) == 5
bases = sorted(r["r_addend"]+4 for r,_,op in selected if op == "lea")
assert bases == [0,900,972]
for b,end in zip(bases,bases[1:]+[1872]):
    labels = {x+b-va for x in expected[b//4:end//4]}
    assert labels <= ins.keys()
    print("switch",hex(table+b), (end-b)//4, "labels", sorted(map(hex,labels)), flush=True)
resolved = set()
for r,dest,op in selected:
    off = r["r_offset"]
    i = one(i for i in ins.values() if i.address+i.size == va+off+4)
    assert i.mnemonic == op
    start = i.address-va
    predicted = dest+r["r_addend"]-(va+off)
    print(hex(i.address),i.mnemonic,i.op_str, "RELA", r["r_info_type"], r["r_addend"],hex(dest), flush=True)
    compare(op,body[start:off+4],raw[start:off+4],[(off-start,predicted)])
    if op == "call":
        reject("peer copy",lambda: compare(op,body[start:off+4],raw[start:off+4],
                                            [(off-start,predicted+min(used)-helper)]))
    resolved.update(range(off,off+4))
assert len(resolved & diff) == 20
print("newly predicted differences",len(resolved & diff),"remaining",len(diff-resolved), flush=True)

# Check compiler CIE, FDE and exception section as complete records.
oe = section(obj,".eh_frame")
er = list(obj.get_section_by_name(".rela.eh_frame").iter_relocations())
fo = one(r["r_offset"] for r in er if sym.get_symbol(r["r_info_sym"])["st_shndx"] == idx)-8
co = fo+4-i32(oe,fo+4)
cf = oe[co:co+4+i32(oe,co)]
ff = oe[fo:fo+4+i32(oe,fo)]
ls = obj.get_section_by_name(".gcc_except_table."+func.name)
assert obj.get_section_by_name(".rela"+ls.name) is None
assert len(ff) == following-fde == 84 and len(cf) == 32
assert [(r["r_offset"]-fo,r["r_info_type"],r["r_addend"],sym.get_symbol(r["r_info_sym"])["st_shndx"])
        for r in er if fo <= r["r_offset"] < fo+len(ff)] == [(8,2,0,idx),(17,2,0,obj.get_section_index(ls.name))]
cr = one(r for r in er if co <= r["r_offset"] < co+len(cf))
assert (cr["r_offset"]-co,cr["r_info_type"],cr["r_addend"],sym.get_symbol(cr["r_info_sym"]).name) == (
    19,2,0,"DW.ref.rust_eh_personality")
slot = one(a for a,t,v in iter_unpack("<QQq",section(elf,".rela.dyn")) if t == 8 and v == 0x5cad7b0)
print("personality R_X86_64_RELATIVE",hex(slot),"-> 0x5cad7b0", flush=True)
compare("CIE",cf,eh[cie-eb:cie-eb+len(cf)],[(19,slot-cie-19)])
exc = elf.get_section_by_name(".gcc_except_table")
lsda = exc["sh_addr"]+unique(exc.data(),ls.data())
assert lsda+len(ls.data()) == following+17+i32(eh,following-eb+17)
print("LSDA",hex(lsda),len(ls.data()),"raw_diff 0",ls.data().hex(), flush=True)
target_frame = eh[fde-eb:following-eb]
fields = [(4,fde+4-cie),(8,va-fde-8),(17,lsda-fde-17)]
compare("FDE",ff,target_frame,fields)
for off in [4,8,17,25]:
    reject("frame bit flip +"+str(off),lambda: compare("FDE",ff,flip(target_frame,off),fields))


def uleb(d,p):
    x = 0
    for shift in range(0,64,7):
        v = d[p]
        p += 1
        x |= (v & 127) << shift
        if v < 128:
            return x,p
    raise ValueError("overlong ULEB")


def check_lsda(d):
    assert d[:2] == b"\xff\x9b"
    size,p = uleb(d,2)
    assert size+p == len(d)-4 and d[p] == 1
    size,p = uleb(d,p+1)
    end = p+size
    rows = []
    last = 0
    while p < end:
        start,p = uleb(d,p)
        n,p = uleb(d,p)
        pad,p = uleb(d,p)
        action,p = uleb(d,p)
        assert last <= start and start in ins and n > 0
        last = start+n
        assert last == len(body) or last in ins
        assert pad in ins and action in (0,1)
        rows.append((start,n,pad,action))
    assert p == end and last == len(body) and d == ls.data()
    return rows


actual = exc.data()[lsda-exc["sh_addr"]:lsda-exc["sh_addr"]+ls.data_size]
rows = check_lsda(actual)
assert len(rows) == 34
print("LSDA start,length,pad,action",rows, flush=True)
for r,_,op in selected:
    if op == "call":
        site = r["r_offset"]-1
        protected = one(row for row in rows if row[0] <= site and site+5 <= sum(row[:2]))
        assert protected == (607,1532,8140,0)
        print("call",hex(va+site),"protected by",protected, flush=True)
for start in (8140,8143,8148):
    i = ins[start]
    assert body[start:start+i.size] == i.bytes
    print("landing",hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str, flush=True)
reject("truncated LSDA",lambda: check_lsda(actual[:-1]))
reject("first nonzero landing pad bit flip",lambda: check_lsda(flip(actual,16)))
print("PASS", flush=True)
