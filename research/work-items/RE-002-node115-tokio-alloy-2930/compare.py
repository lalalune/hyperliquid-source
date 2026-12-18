"""Verify Alloy RLP encoder functions, releases and references against Linux x86-64 #115."""
import argparse
import importlib.util
import io
import re
import json
from pathlib import Path
import struct
from elftools.elf.elffile import ELFFile

from build import ARCHIVES, CASES, HERE, digest, pinned

ITEMS = Path("research/work-items")
path = ITEMS/"RE-002-node115-tokio-error-vtables/compare.py"
pinned(path,"ec6678576e635266a696e61f50b971d788af380287a4912d7ca3d9714bc52936")
spec = importlib.util.spec_from_file_location("vt",path)
vt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vt)

ROLES = {
    "ACCESS": (2930,0x14301f0,0x142faa0),
    "DYNAMIC": (1559,0x142dc20,0x142d420),
    "BLOB": (4844,0x142b800,0x142aee0),
    "AUTHORIZED": (7702,0x1428d10,0x1428460),
}
METHODS = ("rlp_encoded_fields_length","rlp_encode_fields")
START = ROLES["ACCESS"][2]
FIELDS = [dict(offset=p,width=4,kind=k,addend=-4) for p,k in ((1837,2),(1843,9),(1850,2),(1856,9))]


def classify(name):
    for role,(eip,_,_) in ROLES.items():
        if f"alloy_consensus..transaction..eip{eip}..TxEip{eip}" in name:
            for method in METHODS:
                if f"RlpEcdsaEncodableTx$GT${len(method)}{method}17h" in name:
                    return role+"."+method


def location(elf,section):
    assert section.name.startswith(".data.rel.ro.") and section["sh_size"] == 24
    size,line,col = struct.unpack_from("<QII",section.data(),8)
    locator = elf.get_section_by_name(".rela"+section.name)
    r, = locator.iter_relocations()
    sym = elf.get_section(locator["sh_link"]).get_symbol(r["r_info_sym"])
    start = sym["st_value"] + r["r_addend"]
    data = elf.get_section(sym["st_shndx"]).data()
    assert (r["r_offset"],r["r_info_type"]) == (0,1)
    assert 0 <= start < start+size <= len(data)
    source = data[start:start+size].decode().split("/")[-3:]
    return ["/".join(source),line,col]


def compiler(root,tag,meta):
    ruint,eip,lock = CASES[tag]
    assert (meta["ruint"],meta["eip2930"],meta["lock_sha256"]) == (ruint,eip,lock)
    paths = sorted(root.glob("*.o"))
    assert {p.name:digest(p.read_bytes()) for p in paths} == meta["objects"]
    data = (root/"alloy.merged").read_bytes()
    elf = ELFFile(io.BytesIO(data))
    assert elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64"
    found = vt.objects(paths,classify)
    assert len(found) == 8
    info,code = {},{}
    for role in ROLES:
        refs = elf.get_section_by_name(".rela.data.rel.ro."+role)
        assert refs.num_relocations() == len(METHODS)
        symbols = elf.get_section(refs["sh_link"])
        for i,rel in enumerate(refs.iter_relocations()):
            key = role+"."+METHODS[i]
            symbol = symbols.get_symbol(rel["r_info_sym"])
            (m,b), = [pair for pair in found if pair[0]["family"] == key]
            assert (rel["r_offset"],rel["r_info_type"],rel["r_addend"]) == (8*i,1,0)
            assert symbol.name == m["symbol"] and ".alloy_consensus-" in m["object"]
            section = elf.get_section(symbol["st_shndx"])
            assert section.data() == b and section.name == m["section"] == ".text."+m["symbol"]
            m.update(body_sha256=digest(b),length=len(b))
            info[key],code[key] = m,b
    key = "ACCESS.rlp_encode_fields"
    encoder = info[key]
    assert vt.bare(encoder["relocations"]) == FIELDS
    refs = elf.get_section_by_name(".rela"+encoder["section"])
    sym = elf.get_section(refs["sh_link"])
    positions = []
    for field,rel in zip(encoder["relocations"],refs.iter_relocations(),strict=True):
        assert (rel["r_offset"],rel["r_info_type"],rel["r_addend"]) == (field["offset"],field["kind"],-4)
        symbol = sym.get_symbol(rel["r_info_sym"])
        if field["kind"] == 9:
            assert symbol.name == field["symbol"] and symbol.name.endswith("24panic_const_add_overflow")
        else:
            assert symbol["st_value"] == 0
            positions.append(location(elf,elf.get_section(symbol["st_shndx"])))
    assert positions == [[f"alloy-eip2930-{eip}/src/lib.rs",19 if tag=="moved" else 15,68],
                         ["alloy-rlp-0.3.16/src/encode.rs",409,9]]
    return code,dict(methods=info,positions=positions,merged_sha256=digest(data))


def rip(b,u,p):
    return u+p+4+struct.unpack_from("<i",b,p)[0]


def native_edges(target):
    b = target.body(START)
    out = []
    for f in FIELDS:
        p = f["offset"]
        va = rip(b,START,p)
        if f["kind"] == 9:
            assert b[p-2:p] == b"\xff\x15" and va == 0x64df520
            callee = target.rel[va]
            assert callee == 0x1681da0
            out.append(dict(offset=p,slot=va,callee=callee,callee_sha256=digest(target.body(callee))))
        else:
            assert b[p-3:p] == b"\x48\x8d\x3d"
            size,x,y = struct.unpack("<QII",target.read(target.dr,va+8,16))
            source = target.read(target.ro,target.rel[va],size)
            path = source.split(b"z_vendor/",1)[1].decode()
            out.append(dict(offset=p,location=va,path=path,position=[x,y]))
    assert [(r["location"],r["path"],r["position"]) for r in out[::2]] == [
        (0x63f49c8,"alloy-eip2930/src/lib.rs",[15,68]),(0x63f4a58,"alloy-rlp/src/encode.rs",[409,9])]
    caller = 0x29886c0
    body = target.body(caller)
    refs = []
    for off,method in ((0x1f,1),(0x198,1),(0x240,2)):
        assert body[off:off+2] == b"\xff\x15"
        slot = rip(body,caller,off+2)
        assert target.rel[slot] == ROLES["ACCESS"][method]
        refs.append(dict(instruction=caller+off,slot=slot,callee=target.rel[slot]))
    return out,dict(start=caller,end=target.frames[caller],target_sha256=digest(body),references=refs)


def prior_matches(prior,target,build,code):
    data = json.loads(pinned(prior/"census.json","ef8608e006657a9f20bd88ac9e63ec0538c30ca6e5d7cb8cb9c35fb6680424e9"))
    packed = pinned(prior/"bodies.bin","3917072796463c034e94b9d6333f5532cc6da58d4c57915ad2d7dd4a9e02fa7c")
    assert data["target_sha256"] == target.sha and digest(packed) == data["bodies_sha256"]
    assert {r["start"] for r in data["records"]} == {u for k,(_,_,u) in ROLES.items() if k != "ACCESS"}
    anchors = []
    for role,(_,length,encode) in ROLES.items():
        for k,u in zip(METHODS,(length,encode),strict=True):
            if u == START:
                continue
            key = role+"."+k
            b,native = code[key],target.body(u)
            fields = vt.bare(build["methods"][key]["relocations"])
            chk = vt.compare(b,native,fields)
            assert chk["relocation_qualified"] and len(native) != 1860
            if u == encode:
                row, = [r for r in data["records"] if r["start"] == u]
                offset = row["source_offset"]
                assert packed[offset:offset+row["bytes"]] == b
                assert digest(b) == row["source_body_sha256"] and digest(native) == row["target_body_sha256"]
                assert fields == row["relocations"] and chk["raw_equal_bytes"] == row["raw_equal_bytes"]
            anchors.append(dict(start=u,role=key,bytes=len(b),raw_equal_bytes=chk["raw_equal_bytes"],
                                source_sha256=digest(b),target_sha256=digest(native)))
    return anchors


def inspect(root,prior):
    target = vt.Image(Path("artifacts/node/115/hl-node"),vt.TARGET)
    inputs = json.loads((root/"inputs.json").read_bytes())
    builds,variants = {},{}
    for tag in CASES:
        variants[tag],builds[tag] = compiler(root/tag,tag,inputs[tag])
    anchors = prior_matches(prior,target,builds["primary"],variants["primary"])
    print("Seven role anchors, including three original p01 encoder sections, verified independently")
    native = target.body(START)
    code = variants["primary"]["ACCESS.rlp_encode_fields"]
    assert len(native) == len(code) == 1860
    assert all(code[f["offset"]:f["offset"]+4] == bytes(4) for f in FIELDS)
    obs,caller = native_edges(target)
    controls = []
    for tag,(ruint,eip,_) in CASES.items():
        candidate = variants[tag]["ACCESS.rlp_encode_fields"]
        assert len(candidate) == 1860 and (candidate == code) == (tag != "later")
        chk = vt.compare(candidate,native,FIELDS)
        assert chk["raw_equal_bytes"] == (1389 if tag=="later" else 1844)
        assert chk["relocation_qualified"] == (tag != "later")
        positions = builds[tag]["positions"]
        agree = all(x[1:] == y["position"] for x,y in zip(positions,obs[::2],strict=True))
        assert agree == (tag != "moved")
        print(ruint,eip,chk["raw_equal_bytes"],"of 1860 raw,",len(chk["non_relocation_difference_offsets"]),
              "literal differences, source positions",agree)
        if tag != "primary":
            controls.append(dict(variant=tag,source_sha256=digest(candidate),comparison=chk,
                                 positions=positions,location_agreement=agree))
    same = [u for u,end in target.frames.items() if end-u == len(code)]
    hits = [u for u in same if vt.compare(code,target.body(u),FIELDS)["relocation_qualified"]]
    assert hits == [START]
    vt.negative_controls(code,native,FIELDS)
    assert not vt.compare(code,target.read(target.text,START+1,len(code)),FIELDS)["relocation_qualified"]
    print("Unique of",len(same),"same-length FDEs. Rejected 1844 one-bit mutations, four field omissions and one shift")
    row = dict(id="node115-tokio-alloy-2930-142faa0",role="ACCESS.rlp_encode_fields",variant="primary",
               start=START,end=target.frames[START],source_offset=0,source_body_sha256=digest(code),
               target_body_sha256=digest(native),relocations=FIELDS,comparison=vt.compare(code,native,FIELDS),
               observations=obs)
    proof = dict(target_sha256=target.sha,archives=ARCHIVES,anchors=anchors,caller=caller,
                 same_length_fdes=len(same),records=[row],controls=controls,bodies_sha256=digest(code))
    return {"bodies.bin":code,"records.json":proof,"local.json":dict(inputs=inputs,builds=builds)}


def stable(data):
    """Ignore Cargo's build-specific filename prefix only. Keep every object hash."""
    record = json.loads(data)
    for tag in CASES:
        objects = record["inputs"][tag]["objects"]
        suffixes = {}
        prefixes = set()
        for name,h in objects.items():
            prefix,suffix = name.split(".",1)
            assert re.fullmatch("encode-[0-9a-f]{16}",prefix) and suffix not in suffixes
            prefixes.add(prefix)
            suffixes[suffix] = h
        assert len(prefixes) == 1
        record["inputs"][tag]["objects"] = suffixes
        for m in record["builds"][tag]["methods"].values():
            assert m["object_sha256"] == objects[m["object"]]
            m["object"] = m["object"].split(".",1)[1]
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir",type=Path,required=True)
    parser.add_argument("--prior-dir",type=Path,default=ITEMS/"RE-002-i3929-p01-alloy-consensus-rlp")
    parser.add_argument("--output-dir",type=Path)
    parser.add_argument("--strict-local",action="store_true")
    args = parser.parse_args()
    for name, content in inspect(args.target_dir,args.prior_dir).items():
        if not isinstance(content,bytes):
            content = (json.dumps(content,sort_keys=True,separators=(",",":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            (args.output_dir/name).write_bytes(content)
        elif name == "local.json":
            original = pinned(HERE/name,"dce549c84da9d25af50af7464a76b2ed919ea72c96c5cd15076d9a5031ec55ff")
            another = pinned(HERE/"second.json","8351520d8d84732409f9297a16c48c7271de4e13cf8d5a51dcf263c44a364607")
            assert stable(original) == stable(another)
            if args.strict_local:
                assert stable(original) == stable(content)
                print("Verified all object, merged graph and executable hashes")
        else:
            assert (HERE/name).read_bytes() == content
        print(name,vt.digest(content))


if __name__ == "__main__":
    main()
