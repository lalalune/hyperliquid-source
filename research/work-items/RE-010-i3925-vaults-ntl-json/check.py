"""RE-010 #3925. Test typed Ntl readers and their incoming and outgoing edges."""
import hashlib
import io
import json
from pathlib import Path
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

root = Path("research/work-items")
peer = runpy.run_path(str(root/"RE-010-i3925-vaults-json-pairs/check.py"))
v = peer["v"]
image = peer["src"]["Image"]()
data = v.load_target()
assert data == image.data
fs = peer["extents"](data)
slot = json.loads((root/"RE-010-i3925-vaults-outer-rmp/records.json").read_bytes())["personality_slot"]
cases = {
    "first": (0x1ea8510, 0x1f64650, 0x25decf0, 0x25e0210),
    "second": (0x402c950, 0x3ff2cc0, 0x46a6d80, 0x46a8910),
}


def symbols(out, k, unit):
    found = {}
    for p in sorted((out/k/"objects").glob("*.o")):
        elf = ELFFile(io.BytesIO(p.read_bytes()))
        tab = elf.get_section_by_name(".symtab")
        for s in tab.iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                continue
            name = s.name
            if unit in name and "NtlPriv" in name:
                if "visit_seq" in name and "StrRead" in name:
                    role = "seq"
                elif "visit_i64" in name and "serde_json" in name and name.startswith("_RNC"):
                    role = "negative"
                elif "Expected3fmt" in name:
                    role = "fmt"
                else:
                    continue
            elif unit in name and "Ntl" in name and "StrRead" in name and "11Deserialize11deserialize" in name:
                role = "ntl"
            elif "StrRead" in name and "9___Visitor" in name and "9Ownership" in name:
                role = "owner"
            elif "StrRead" in name and "9___Visitor" in name and "16ParentVaultState" in name:
                role = "parent"
            else:
                continue
            sec = elf.get_section(s["st_shndx"])
            assert not s["st_value"] and len(sec.data()) == s["st_size"]
            rel = elf.get_section_by_name(".rela"+sec.name)
            fields = [(r["r_offset"],r["r_info_type"],r["r_addend"],tab.get_symbol(r["r_info_sym"]).name)
                      for r in rel.iter_relocations()]
            assert role not in found, (role,name)
            found[role] = (name, sec.data(), fields)
    assert set(found) == {"owner","parent","ntl","seq","negative","fmt"}, sorted(found)
    return found


def read(a,n):
    return v.va_bytes(data,a,n)


def dest(a,off):
    return a+off+4+struct.unpack("<i",read(a+off,4))[0]


def compare(a,s):
    name,code,fields = s
    n = len(code)
    assert fs[a]["section"] == ".text" and fs[a]["end"] == a+n
    t = read(a,n)
    mask = set()
    for off,kind,add,_ in fields:
        assert kind in (2,4,9) and 0 <= off <= n-4 and code[off:off+4] == bytes(4)
        mask.update(range(off,off+4))
    assert len(mask) == 4*len(fields) and 0 not in mask
    diff = [i for i,b in enumerate(code) if t[i] != b]
    assert diff and set(diff) <= mask, (hex(a), sorted(set(diff)-mask)[:10])
    corrupted = bytes([code[0]^1])+code[1:]
    assert not all(corrupted[i] == t[i] for i in range(n) if i not in mask)
    return dict(start=a, end=a+n, fde=fs[a]["fde"], raw_equal=n-len(diff),
                object_sha256=hashlib.sha256(code).hexdigest(),
                target_sha256=hashlib.sha256(t).hexdigest(),
                fields=[r[:3] for r in fields])


def object_table(out,k,obj):
    def ref(role,pos):
        s, = [s for off,kind,add,s in obj[role][2] if off == pos and kind == 2 and add == -4]
        return s

    table = ref("ntl",752)
    assert ref("ntl",1091) == ref("seq",152) == table
    template = ref("fmt",37)
    seen = []
    for p in (out/k/"objects").glob("*.o"):
        elf = ELFFile(io.BytesIO(p.read_bytes()))
        tab = elf.get_section_by_name(".symtab")
        for s in tab.iter_symbols():
            if s.name not in (table,template) or s["st_shndx"] == "SHN_UNDEF":
                continue
            seen.append(s.name)
            sec = elf.get_section(s["st_shndx"])
            i = s["st_value"]
            if s.name == template:
                assert sec.data()[i:i+19] == read(0x439d67,19)
                continue
            assert i == 0 and sec.data() == struct.pack("<QQQQ",0,0,1,0)
            rel, = elf.get_section_by_name(".rela"+sec.name).iter_relocations()
            assert (rel["r_offset"],rel["r_info_type"],rel["r_addend"]) == (24,1,0)
            assert tab.get_symbol(rel["r_info_sym"]).name == obj["fmt"][0]
    assert sorted(seen) == sorted([table,template])


def table(a):
    t = dest(a,752)
    assert t == dest(a,1091)
    seq = dest(a,297)
    assert dest(seq,152) == t
    assert read(t,24) == struct.pack("<QQQ",0,0,1)
    fmt = image.relative[t+24]
    return t,fmt,dest(fmt,37)


def frames(a,parts):
    c,f,ls = parts
    r = fs[a]
    assert len(c) == 32 and len(f) in (64,68) and len(ls) == 88
    assert c[19:23] == f[8:12] == f[17:21] == bytes(4)
    cie,fde = bytearray(c),bytearray(f)
    struct.pack_into("<i",cie,19,slot-r["cie"]-19)
    struct.pack_into("<Ii",fde,4,r["fde"]+4-r["cie"],a-r["fde"]-8)
    struct.pack_into("<i",fde,17,r["lsda"]-r["fde"]-17)
    for part,b in (("cie",cie),("fde",fde)):
        target = peer["frame"](data,r,part)
        if part == "fde":
            assert len(target) == 64 and b[4:64] == target[4:]
            assert b[64:] == bytes(len(b)-64) and int.from_bytes(b[:4],"little") == len(b)-4
        else:
            assert target == b
    assert read(r["lsda"],len(ls)) == ls
    return dict(cie=cie.hex(),fde=fde.hex(),lsda=ls.hex())


def read_frames(out,model,name):
    body = bytes.fromhex(model['body'])
    found = []
    for path in (out/model['kind']/'objects').glob('*.o'):
        raw = path.read_bytes()
        if body not in raw:
            continue
        obj = ELFFile(io.BytesIO(raw))
        tab = obj.get_section_by_name('.symtab')
        eh = obj.get_section_by_name('.eh_frame').data()
        rs = {r['r_offset']:r for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()}

        def ref(pos):
            r = rs[pos]
            assert r['r_info_type']==2 and r['r_addend']==0
            return tab.get_symbol(r['r_info_sym'])

        def record(pos):
            n, = struct.unpack_from('<I',eh,pos)
            return eh[pos:pos+n+4]

        for sym in tab.iter_symbols():
            if sym.name != name or sym['st_info']['type']!='STT_FUNC' or sym['st_size']!=len(body):
                continue
            if obj.get_section(sym['st_shndx']).data()!=body:
                continue
            assert sym['st_value']==0
            pc, = [pos for pos,r in rs.items() if tab.get_symbol(r['r_info_sym'])['st_shndx']==sym['st_shndx']]
            assert ref(pc)['st_value']==0
            c = pc-4-struct.unpack_from('<I',eh,pc-4)[0]
            assert ref(c+19).name.endswith('rust_eh_personality')
            exception = ref(pc+9)
            section = obj.get_section(exception['st_shndx'])
            assert section.name.startswith('.gcc_except_table') and exception['st_value']==0
            assert not obj.get_section_by_name('.rela'+section.name)
            found.append((record(c),record(pc-8),section.data()))
    result, = found
    return result


def message_names():
    # Test the public names independently of the JSON newtype wrapper.
    p = root/"RE-002-node115-elf-rmp-message-readers/records.json"
    d = json.loads(p.read_bytes())
    assert d["target_sha256"] == v.TARGET_SHA256
    rows = {r["start"]:r for r in d["records"]}
    results = []
    for unit,struct_name,sites,count in (
        ("Ntl","Ownership",(0x1c46fa0,0x332a1f0,0x4bc4210),2),
        ("UsdcNtl","ParentVaultState",(0x1935380,0x31a1270,0x4903120),4),
    ):
        for a in sites:
            r = rows[a]
            model = d["models"][r["model"]]
            assert r["title"] == "struct "+struct_name and r["end"] == fs[a]["end"]
            assert hashlib.sha256(read(a,r["end"]-a)).hexdigest() == r["sha256"]
            words = []
            for f in model["fields"]:
                if f.get("bytes") not in ("4e746c","557364634e746c"):
                    continue
                assert f["kind"] == 2 and f["addend"] == -4
                addr = dest(a,f["offset"])
                assert bytes.fromhex(f["bytes"]) == read(addr,len(unit)) == unit.encode()
                words.append([a+f["offset"],addr])
            assert len(words) == count
            print(hex(a),struct_name,unit,len(words),hex(words[0][1]))
            results.append(dict(start=a,end=r["end"],model=r["model"],unit=unit,words=words))
    return results


def run(out):
    rows = []
    for k,(owner,parent,one,two) in cases.items():
        for role,outer,a,count in (("owner",owner,one,2),("parent",parent,two,4)):
            obj = symbols(out,k,"3qty" if role == "owner" else "4usdc")
            object_table(out,k,obj)
            name,code,fields = obj["ntl"]
            parts = read_frames(out,dict(body=code.hex(),kind=k),name)
            hits = v.masked_hits(data,code,[dict(offset=f[0],width=4) for f in fields])
            assert one in hits and two in hits and len(hits) > 2
            assert len(fields) == 40
            outer_record = compare(outer,obj[role])
            refs = [off for off,kind,add,s in obj[role][2] if s == name and kind == 4 and add == -4]
            assert len(refs) == count, (role,refs)
            for off in refs:
                assert read(outer+off-1,1) == b"\xe8" and dest(outer,off) == a
            record = compare(a,obj["ntl"])
            edges = {}
            for key,off in (("seq",297),("negative",537)):
                sym, = [s for pos,kind,add,s in fields if pos == off and kind == 4 and add == -4]
                assert sym.split(".llvm.")[0] == obj[key][0].split(".llvm.")[0]
                assert read(a+off-1,1) == b"\xe8"
                edges[key] = compare(dest(a,off),obj[key])
            t,fmt,string = table(a)
            assert string == 0x439d67 and read(string,19) == b"\x03u64\xc0\x0c for NtlPriv\x00"
            edges["formatter"] = compare(fmt,obj["fmt"])
            rows.append(dict(region=k,outer=outer_record,calls=[outer+o-1 for o in refs],
                             ntl=record,masked_hits=hits,table=t,fmt=fmt,template=string,
                             frames=frames(a,parts),**edges))
            print(k,role,hex(outer),hex(a),len(refs),len(hits),hex(t),hex(fmt),record["raw_equal"])
        assert table(one)[0] != table(two)[0]
        if k == "second":
            assert 0x46a8200 in hits
            compare(0x46a8200,obj["ntl"])
            bad = table(0x46a8200)[2]
            assert read(bad,22) == b"\x03u64\xc0\x0f for BigNtlPriv\x00"
    return dict(target_sha256=v.TARGET_SHA256,rows=rows,message_names=message_names())


if __name__ == "__main__":
    result = run(Path(sys.argv[1]))
    path = Path(__file__).with_name("records.json")
    rendered = json.dumps(result,indent=2)+"\n"
    if sys.argv[2:] == ["--write"]:
        path.write_text(rendered, encoding="utf-8")
    else:
        assert not sys.argv[2:] and path.read_text(encoding="utf-8") == rendered
