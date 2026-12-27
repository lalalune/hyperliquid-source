"""Static reader, dispatch and exception metadata comparison. Run from repo root."""
from pathlib import Path
from struct import unpack_from, iter_unpack
from hashlib import sha256
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

EXPECTED_OFFLINE_LOG_EXACT = ['node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'reader _RINvMsi_NtCsimcn7ajkOZV_9rmp_serde6decodeINtB6_12DeserializerINtB6_13ReadRefReaderShEE9any_innerNtNvXNvNtCscwNf2oZjzsV_16alt_state_decode4exchsj_1__NtB1D_17SubAccountTrackerNtNtCsef0xXkYgqSF_10serde_core2de11Deserialize11deserialize9___VisitorEB1F_ 6e2f818f4b8a5c429ed7f763335e580f556f4631135a2acb4585f0c6c8425536', "reader raw 7862 of 8286 outside RELA 7842 equal, fields [('0x55', 2, -4), ('0xa1', 2, -4), ('0xc2', 9, -4), ('0xef', 2, 896), ('0x176', 2, -4), ('0x24e', 2, 968), ('0x26f', 9, -4), ('0x2c7', 4, -4), ('0x38b', 4, -4), ('0x3ea', 4, -4), ('0x416', 4, -4), ('0x478', 4, -4), ('0x4e6', 4, -4), ('0x6a0', 9, -4), ('0x6bd', 4, -4), ('0x70d', 2, -4), ('0x71a', 2, -4), ('0x77a', 4, -4), ('0x7f4', 4, -4), ('0x857', 4, -4), ('0x90a', 2, -4), ('0x917', 2, -4), ('0x97e', 4, -4), ('0xbbb', 2, -4), ('0xbe3', 2, -4), ('0xbef', 2, -4), ('0xbf9', 4, -4), ('0xc8b', 2, -4), ('0xc92', 2, -4), ('0xca4', 4, -4), ('0xd49', 2, -4), ('0xdd7', 4, -4), ('0xe3d', 4, -4), ('0xeb1', 4, -4), ('0xebb', 4, -4), ('0xed5', 9, -4), ('0xff4', 2, -4), ('0x101c', 2, -4), ('0x1028', 2, -4), ('0x1032', 4, -4), ('0x1085', 4, -4), ('0x1092', 4, -4), ('0x10b9', 9, -4), ('0x10ea', 4, -4), ('0x12b5', 9, -4), ('0x12fd', 2, -4), ('0x132e', 9, -4), ('0x134f', 4, -4), ('0x13aa', 4, -4), ('0x14ed', 2, -4), ('0x14f4', 2, -4), ('0x14fb', 4, -4), ('0x1600', 4, -4), ('0x161d', 9, -4), ('0x1650', 4, -4), ('0x165a', 4, -4), ('0x1670', 9, -4), ('0x16e0', 4, -4), ('0x1806', 4, -4), ('0x1832', 9, -4), ('0x1842', 4, -4), ('0x19c1', 2, -4), ('0x19c7', 9, -4), ('0x1b50', 2, -4), ('0x1be9', 2, -4), ('0x1c0b', 2, -4), ('0x1c1a', 2, -4), ('0x1c27', 4, -4), ('0x1c78', 2, -4), ('0x1c9a', 2, -4), ('0x1ca9', 2, -4), ('0x1cb6', 4, -4), ('0x1d02', 2, -4), ('0x1d08', 9, -4), ('0x1d0f', 2, -4), ('0x1d15', 9, -4), ('0x1d1c', 2, -4), ('0x1d22', 9, -4), ('0x1d65', 2, -4), ('0x1d6b', 9, -4), ('0x1d77', 2, -4), ('0x1dbc', 2, -4), ('0x1dc2', 9, -4), ('0x1dce', 2, -4), ('0x1e20', 9, -4), ('0x1e65', 2, -4), ('0x1e6b', 9, -4), ('0x1e74', 2, -4), ('0x1e7a', 9, -4), ('0x1e83', 2, -4), ('0x1e89', 9, -4), ('0x1e9b', 4, -4), ('0x1eb0', 4, -4), ('0x1eb8', 4, -4), ('0x1ec8', 4, -4), ('0x1edd', 4, -4), ('0x1ef2', 4, -4), ('0x1efd', 9, -4), ('0x1f18', 4, -4), ('0x1f2a', 4, -4), ('0x1f35', 9, -4), ('0x1f4e', 4, -4), ('0x1f77', 9, -4), ('0x1f99', 4, -4), ('0x1fa1', 4, -4), ('0x1fbb', 4, -4), ('0x1fc3', 9, -4), ('0x202b', 4, -4), ('0x204c', 4, -4), ('0x2054', 4, -4), ('0x205a', 9, -4)]", 'frame 0x1094528 cie 0x103d604 reader 0x18c1e80 0x18c3ede', "standalone local_bytes_rmp 4883fa150f84d900000083fa140f854f010000803e750f8546010000807e01730f853c010000807e02650f8532010000807e03720f8528010000807e045f0f851e010000807e05740f8514010000807e066f0f850a010000807e075f0f8500010000807e08730f85f6000000807e09750f85ec000000807e0a620f85e2000000807e0b5f0f85d8000000807e0c610f85ce000000807e0d630f85c4000000807e0e630f85ba000000807e0f6f0f85b0000000807e10750f85a6000000807e116e0f859c000000807e12740f8592000000807e13730f858800000031c0884701c60709c3803e73757a807e01757574807e0262756e807e035f7568807e04617562807e0563755c807e06637556807e076f7550807e0875754a807e096e7544807e0a74753e807e0b5f7538807e0c747532807e0d6f752c807e0e5f7526807e0f6d7520807e1061751a807e11737514807e1274750e807e13657508b001807e14727402b002884701c60709c3 hits ['0x1828160', '0x2fadfe0', '0x4801510']", "peer [('0x318e1fc', '0x2fadfe0'), ('0x318e333', '0x2fadfe0')]", "peer [('0x4c0ba8c', '0x4801510'), ('0x4c0bbc3', '0x4801510')]", 'helper section .text._RINvXNvXNvNtCscwNf2oZjzsV_16alt_state_decode4exchsj_1__NtB8_17SubAccountTrackerNtNtCsef0xXkYgqSF_10serde_core2de11Deserialize11deserializeNtB3_14___FieldVisitorNtB1h_7Visitor11visit_bytesNtNtCsimcn7ajkOZV_9rmp_serde6decode5ErrorEBa_', 'helper section .text._RINvXNvXNvNtCscwNf2oZjzsV_16alt_state_decode4exchsj_1__NtB8_17SubAccountTrackerNtNtCsef0xXkYgqSF_10serde_core2de11Deserialize11deserializeNtB3_14___FieldVisitorNtB1h_7Visitor11visit_bytesNtNtCsimcn7ajkOZV_9rmp_serde6decode5ErrorEBa_', "switch 0x4b85b0 225 labels ['0x123', '0x1e8d', '0x93e', '0x9fa', '0xa19', '0xa43', '0xa75', '0xaa2', '0xaad', '0xaba', '0xae1', '0xaf', '0xb08', '0xb35', '0xb5f', '0xb7e', '0xdb']", "switch 0x4b8934 18 labels ['0xcd1', '0xcdb', '0xd08', '0xd12', '0xd1c', '0xd3f', '0xd59', '0xd63', '0xfc']", "switch 0x4b897c 225 labels ['0x1b61', '0x1e8d', '0x25b', '0x406', '0x4b5', '0x519', '0x546', '0x569', '0x59a', '0x5c7', '0x5ea', '0x60e', '0x63b', '0x66c', '0x783', '0x7b5', '0x7fd']", '0x18c1f1e lea rcx, [rip - 0x1409975] RELA 2 -4 0x4b85b0', 'lea 7 raw_diff [3, 4, 5, 6] placed_diff 0 object 488d0d00000000 target 488d0d8b66bffe predicted [(3, -21010805)]', '0x18c1f6c lea rdx, [rip - 0x140963f] RELA 2 896 0x4b85b0', 'lea 7 raw_diff [3, 4, 5, 6] placed_diff 0 object 488d1500000000 target 488d15c169bffe predicted [(3, -21009983)]', '0x18c20cb lea rdi, [rip - 0x1409756] RELA 2 968 0x4b85b0', 'lea 7 raw_diff [3, 4, 5, 6] placed_diff 0 object 488d3d00000000 target 488d3daa68bffe predicted [(3, -21010262)]', '0x18c253c call 0x1828160 RELA 4 -4 0x1828160', 'call 5 raw_diff [1, 2, 3, 4] placed_diff 0 object e800000000 target e81f5cf6ff predicted [(1, -631777)]', 'rejected peer copy', '0x18c2673 call 0x1828160 RELA 4 -4 0x1828160', 'call 5 raw_diff [1, 2, 3, 4] placed_diff 0 object e800000000 target e8e85af6ff predicted [(1, -632088)]', 'rejected peer copy', 'newly predicted differences 20 remaining 404', 'personality R_X86_64_RELATIVE 0x64efa28 -> 0x5cad7b0', 'CIE 32 raw_diff [19, 20, 21, 22] placed_diff 0 object 1c00000000000000017a504c5200017810079b000000001b1b0c070890010000 target 1c00000000000000017a504c5200017810079b11244b051b1b0c070890010000 predicted [(19, 88810513)]', 'LSDA 0x1aa7fc 216 raw_diff 0 ff9bd00101ca0100df040000df04fc0bcc3f00db1091070000ec1711c73f00881920a13e00a81987030000af1c12a13e00a61d0f813e00a52011bc3d00fa200fa43d008921ec0a0000f52b0fd73e00c52c0f803f00d42cea060000be330d8f3d009738a301c73f00ba39a8010000e23a0da53f00b93b0db93e00963c0ec73f00e23c0d833e00f13c0de63d00803d0dd13d00923d0dfb3d019f3d200000bf3d0dd84001d43d22fb3d018f3e0dc13f01a43e0ab33e01c53e0dc13f01d23e600000b23f0dc13f01a2402ed84001d0400e00007f000000000000', 'FDE 84 raw_diff [4, 5, 6, 8, 9, 10, 17, 18, 19, 20] placed_diff 0 object 5000000088aa0000000000005e2000000400000000410e10420e18420e20420e28420e30410e38470ed00783078c068d058e048f03860202bf0e38410e30420e28420e20420e18420e10410e08410ed007000000 target 50000000286f050050d982005e20000004c36211ff410e10420e18420e20420e28420e30410e38470ed00783078c068d058e048f03860202bf0e38410e30420e28420e20420e18420e10410e08410ed007000000 predicted [(4, 356136), (8, 8575312), (17, -15637821)]', 'rejected frame bit flip +4', 'rejected frame bit flip +8', 'rejected frame bit flip +17', 'rejected frame bit flip +25', 'LSDA start,length,pad,action [(0, 607, 0, 0), (607, 1532, 8140, 0), (2139, 913, 0, 0), (3052, 17, 8135, 0), (3208, 32, 7969, 0), (3240, 391, 0, 0), (3631, 18, 7969, 0), (3750, 15, 7937, 0), (4133, 17, 7868, 0), (4218, 15, 7844, 0), (4233, 1388, 0, 0), (5621, 15, 8023, 0), (5701, 15, 8064, 0), (5716, 874, 0, 0), (6590, 13, 7823, 0), (7191, 163, 8135, 0), (7354, 168, 0, 0), (7522, 13, 8101, 0), (7609, 13, 7993, 0), (7702, 14, 8135, 0), (7778, 13, 7939, 0), (7793, 13, 7910, 0), (7808, 13, 7889, 0), (7826, 13, 7931, 1), (7839, 32, 0, 0), (7871, 13, 8280, 1), (7892, 34, 7931, 1), (7951, 13, 8129, 1), (7972, 10, 7987, 1), (8005, 13, 8129, 1), (8018, 96, 0, 0), (8114, 13, 8129, 1), (8226, 46, 8280, 1), (8272, 14, 0, 0)]', 'call 0x18c253c protected by (607, 1532, 8140, 0)', 'call 0x18c2673 protected by (607, 1532, 8140, 0)', 'landing 0x18c3e4c 4889c3 mov rbx, rax', 'landing 0x18c3e4f 488b442408 mov rax, qword ptr [rsp + 8]', 'landing 0x18c3e54 4889842480000000 mov qword ptr [rsp + 0x80], rax', 'rejected truncated LSDA', 'rejected first nonzero landing pad bit flip', 'PASS']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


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
          "target", target.hex(), "predicted", fields)


def reject(name, check):
    try:
        check()
    except AssertionError:
        print("rejected", name)
        return
    raise ValueError(name)


def flip(data, off):
    return data[:off] + bytes([data[off] ^ 1]) + data[off+1:]


node = Path("artifacts/node/115/hl-node")
digest = sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
elf = ELFFile(node.open("rb"))
obj = ELFFile(one(Path("work/v7/release/deps").glob("seqmap*alt_state*cgu.00*.o")).open("rb"))
lib = ELFFile(open("work/v7/lib.o", "rb"))
sym = obj.get_section_by_name(".symtab")
func = one(s for s in sym.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
           and "any_inner" in s.name and "SubAccountTracker" in s.name and s["st_size"] == 8286)
idx = func["st_shndx"]
body = obj.get_section(idx).data()
assert func["st_value"] == 0 and len(body) == 8286
print("reader", func.name, sha256(body).hexdigest())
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
      "equal, fields", [(hex(r["r_offset"]),r["r_info_type"],r["r_addend"]) for r in rels])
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
print("frame",hex(fde),"cie",hex(cie),"reader",hex(va),hex(va+len(body)))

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
print("standalone local_bytes_rmp",matcher.hex(), "hits",sorted(map(hex,matches)))
used = set()
for peer, pf in [(0x318db60,0x11d5b8c),(0x4c0b3f0,0x12e8a54)]:
    assert bounds(pf) == (peer,8461)
    calls = [(i.address, i.address+5+i32(i.bytes,1))
             for i in decode(peer,text[peer-base:peer-base+8461]).values()
             if i.bytes[0] == 0xe8 and i.address+5+i32(i.bytes,1) in matches]
    assert len(calls) == 2
    used.add(one({dest for _,dest in calls}))
    print("peer", [(hex(a),hex(b)) for a,b in calls])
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
        print("helper section",sec.name)
        selected.append((r,helper,"call"))
assert len(selected) == 5
bases = sorted(r["r_addend"]+4 for r,_,op in selected if op == "lea")
assert bases == [0,900,972]
for b,end in zip(bases,bases[1:]+[1872]):
    labels = {x+b-va for x in expected[b//4:end//4]}
    assert labels <= ins.keys()
    print("switch",hex(table+b), (end-b)//4, "labels", sorted(map(hex,labels)))
resolved = set()
for r,dest,op in selected:
    off = r["r_offset"]
    i = one(i for i in ins.values() if i.address+i.size == va+off+4)
    assert i.mnemonic == op
    start = i.address-va
    predicted = dest+r["r_addend"]-(va+off)
    print(hex(i.address),i.mnemonic,i.op_str, "RELA", r["r_info_type"], r["r_addend"],hex(dest))
    compare(op,body[start:off+4],raw[start:off+4],[(off-start,predicted)])
    if op == "call":
        reject("peer copy",lambda: compare(op,body[start:off+4],raw[start:off+4],
                                            [(off-start,predicted+min(used)-helper)]))
    resolved.update(range(off,off+4))
assert len(resolved & diff) == 20
print("newly predicted differences",len(resolved & diff),"remaining",len(diff-resolved))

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
print("personality R_X86_64_RELATIVE",hex(slot),"-> 0x5cad7b0")
compare("CIE",cf,eh[cie-eb:cie-eb+len(cf)],[(19,slot-cie-19)])
exc = elf.get_section_by_name(".gcc_except_table")
lsda = exc["sh_addr"]+unique(exc.data(),ls.data())
assert lsda+len(ls.data()) == following+17+i32(eh,following-eb+17)
print("LSDA",hex(lsda),len(ls.data()),"raw_diff 0",ls.data().hex())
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
print("LSDA start,length,pad,action",rows)
for r,_,op in selected:
    if op == "call":
        site = r["r_offset"]-1
        protected = one(row for row in rows if row[0] <= site and site+5 <= sum(row[:2]))
        assert protected == (607,1532,8140,0)
        print("call",hex(va+site),"protected by",protected)
for start in (8140,8143,8148):
    i = ins[start]
    assert body[start:start+i.size] == i.bytes
    print("landing",hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
reject("truncated LSDA",lambda: check_lsda(actual[:-1]))
reject("first nonzero landing pad bit flip",lambda: check_lsda(flip(actual,16)))
print("PASS")
