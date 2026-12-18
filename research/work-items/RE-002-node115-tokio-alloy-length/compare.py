"""Verify public Alloy EIP-4844 encoded length on Linux x86-64 #115."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
from elftools.elf.elffile import ELFFile

from build import ARCHIVES, CASES, FILES, HERE, JEM_SHA, VERSIONS, digest, pinned

ITEMS = Path("research/work-items")
path = ITEMS/"RE-002-node115-tokio-error-vtables/compare.py"
pinned(path,"ec6678576e635266a696e61f50b971d788af380287a4912d7ca3d9714bc52936")
spec = importlib.util.spec_from_file_location("vt",path)
vt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vt)

LENGTH = "eip2718_encoded_length"
INNER = "rlp_encoded_length_with_signature"
FIELDS = "rlp_encoded_fields_length"
HASH = "tx_hash"
ROLES = {"BLOB":(4844,0x142b800),"AUTH":(7702,0x1428d10)}
START = 0x17171a0
CALLER = 0x1717300
SOURCES = {
    0x640cda8: ("alloy-consensus","2.1.1","src/transaction/rlp.rs",42,13),
    0x640d1a8: ("alloy-rlp","0.3.16","src/header.rs",170,9),
    0x640cdc0: ("alloy-consensus","2.1.1","src/transaction/rlp.rs",62,9),
}


def classify(name):
    for method in (HASH,INNER,LENGTH,FIELDS):
        if "alloy_consensus" in name and f"{len(method)}{method}17h" in name:
            return method


def compiler(root,meta):
    paths = sorted(root.glob("*.o"))
    assert {p.name:digest(p.read_bytes()) for p in paths} == meta["objects"]
    data = (root/"alloy.merged").read_bytes()
    elf = ELFFile(io.BytesIO(data))
    assert elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL"
    found = vt.objects(paths,classify)
    symbols = {m["symbol"]:(m,b) for m,b in found}
    assert len(symbols) == len(found)
    code,methods = {},{}

    def bind(key,symbol,method):
        m,b = symbols[symbol]
        assert m["family"] == method and m["section"] == ".text."+symbol
        assert elf.get_section_by_name(m["section"]).data() == b
        assert symbol not in {v["symbol"] for v in methods.values()}
        m.update(length=len(b),body_sha256=digest(b))
        code[key],methods[key] = b,m

    for key,(eip,_) in ROLES.items():
        for prefix,method in (("",LENGTH),("RLP_",INNER),("HASH_",HASH)):
            name = prefix+key
            refs = elf.get_section_by_name(".rela.data.rel.ro."+name)
            rel, = refs.iter_relocations()
            symbol = elf.get_section(refs["sh_link"]).get_symbol(rel["r_info_sym"])
            assert (rel["r_offset"],rel["r_info_type"],rel["r_addend"]) == (0,1,0)
            bind(name,symbol.name,method)
        fields = methods[key]["relocations"]
        typed = fields[0]["symbol"]
        assert f"eip{eip}..TxEip{eip}" in typed
        bind("FIELDS_"+key,typed,FIELDS)
        assert methods["RLP_"+key]["relocations"][0]["symbol"] == typed
        assert methods["HASH_"+key]["relocations"][0]["symbol"] == methods[key]["symbol"]
        assert len(code["RLP_"+key]) == 316 and len(code[key]) == 338
        assert len(fields) == 7 and [f["kind"] for f in fields] == [9,2,9,2,9,2,9]
        assert all("panic_const_add_overflow" in f["symbol"] for f in fields[2::2])
    assert code["BLOB"] == code["AUTH"] and code["RLP_BLOB"] == code["RLP_AUTH"]
    return code,dict(methods=methods,merged_sha256=digest(data)),elf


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
    return data[start:start+size].decode(),line,col


def rip(b,u,p):
    return u+p+4+struct.unpack_from("<i",b,p)[0]


def inspect(root):
    target = vt.Image(Path("artifacts/node/115/hl-node"),vt.TARGET)
    inputs = json.loads((root/"inputs.json").read_bytes())
    assert inputs["archives"] == ARCHIVES and inputs["files"] == FILES
    assert inputs["allocator_sha256"] == JEM_SHA
    builds,controls = {},[]
    for version in VERSIONS:
        builds[version] = {}
        for tag in CASES:
            meta = inputs["builds"][version]["cases"][tag]
            parts,local,graph = compiler(root/version/tag,meta)
            builds[version][tag] = local
            caller_len = {"1.11.1":{"multi":1147,"single":1123},
                          "1.12.2":{"multi":1123,"single":1106}}[version][tag]
            for key in ROLES:
                assert len(parts["HASH_"+key]) == caller_len
            if version == "1.11.1" and tag == "multi":
                code,methods,elf = parts,local["methods"],graph
            assert parts["BLOB"] == code["BLOB"]
            print("bytes",version,tag,"length",len(parts["BLOB"]),"RLP",len(parts["RLP_BLOB"]),"caller",caller_len)
            controls.append(dict(version=version,variant=tag,caller_length=caller_len,
                                 caller_sha256=digest(parts["HASH_BLOB"]),length_sha256=digest(parts["BLOB"])))
    anchors = []
    for key,(eip,u) in ROLES.items():
        native,b = target.body(u),code["FIELDS_"+key]
        assert len(b) == len(native)
        fields = vt.bare(methods["FIELDS_"+key]["relocations"])
        chk = vt.compare(b,native,fields)
        assert chk["relocation_qualified"]
        anchors.append(dict(key=key,eip=eip,start=u,length=len(b),source_sha256=digest(b),
                            target_sha256=digest(native),comparison=chk))
    native = target.body(START)
    method = methods["BLOB"]
    b = code["BLOB"]
    fields = vt.bare(method["relocations"])
    assert fields == vt.bare(methods["AUTH"]["relocations"])
    assert [f["offset"] for f in fields] == [6,302,308,315,321,328,334]
    assert all(f["width"] == 4 and f["addend"] == -4 and b[f["offset"]:f["offset"]+4] == bytes(4) for f in fields)
    chk = vt.compare(b,native,fields)
    assert len(native) == len(b) == 338 and chk["relocation_qualified"] and not chk["raw_equal"]
    assert chk["raw_equal_bytes"] == chk["non_relocation_bytes"] == 310
    controls_338 = [u for u,e in target.frames.items() if e-u == 338]
    assert [u for u in controls_338 if vt.compare(b,target.body(u),fields)["relocation_qualified"]] == [START]
    vt.negative_controls(b,native,fields)
    assert not vt.compare(b,target.read(target.text,START+1,len(b)),fields)["relocation_qualified"]
    print("0x17171a0",chk["raw_equal_bytes"],"of",len(native),"raw, seven unresolved fields")
    print("Rejected 310 literal mutations, seven omissions and a shift. Same-size FDEs",len(controls_338))
    observations = []
    refs = elf.get_section_by_name(".rela"+method["section"])
    symbols = elf.get_section(refs["sh_link"])
    for i,(f,r) in enumerate(zip(method["relocations"],refs.iter_relocations(),strict=True)):
        p,k = f["offset"],f["kind"]
        assert (r["r_offset"],r["r_info_type"],r["r_addend"]) == (p,k,-4)
        sym = symbols.get_symbol(r["r_info_sym"])
        va = rip(native,START,p)
        if k == 9:
            assert native[p-2:p] == b"\xff\x15" and sym.name == f["symbol"]
            dest = target.rel[va]
            if i == 0:
                assert (va,dest) == (0x64df900,0x142b800)
                assert dest == ROLES["BLOB"][1] and dest != ROLES["AUTH"][1]
            else:
                assert (va,dest) == (0x64df520,0x1681da0)
            edge = dict(slot=va,callee=dest,target_sha256=digest(target.body(dest)))
        else:
            assert k == 2 and native[p-2] == 0x8d and sym["st_value"] == 0
            package,version,source,line,col = SOURCES[va]
            path,x,y = location(elf,elf.get_section(sym["st_shndx"]))
            assert path.endswith(f"{package}-{version}/{source}") and (x,y) == (line,col)
            n,j,q = struct.unpack("<QII",target.read(target.dr,va+8,16))
            label = target.read(target.ro,target.rel[va],n)
            assert label.endswith(f"z_vendor/{package}/{source}".encode()) and (j,q) == (line,col)
            edge = dict(location=va,path=f"{package}/{source}",position=[x,y])
        observations.append(dict(offset=p,**edge))
    assert [e["location"] for e in observations if "location" in e] == list(SOURCES)
    h = target.body(CALLER)
    assert h[0x20] == 0xe8 and rip(h,CALLER,0x21) == START
    assert h[0x65:0x6a] == b"\x41\xc6\x04\x24\x03"
    assert h[0x76:0x78] == b"\xff\x15" and target.rel[rip(h,CALLER,0x78)] == 0x142b800
    assert h[0x208:0x20a] == b"\xff\x15" and target.rel[rip(h,CALLER,0x20a)] == 0x142aee0
    assert len(h) == 1232
    print("Wrong EIP-7702 role rejected by first length call. EIP-4844 hash caller remains unequal at 1232 bytes")
    caller = dict(start=CALLER,length=len(h),target_sha256=digest(h),tag=3,calls=[START,0x142b800,0x142aee0])
    record = dict(id="node115-tokio-alloy-length-17171a0",role="BLOB",transaction=4844,method=LENGTH,
                  start=START,end=target.frames[START],source_offset=0,source_body_sha256=digest(b),
                  target_body_sha256=digest(native),relocations=fields,comparison=chk,observations=observations)
    proof = dict(target_sha256=target.sha,archives=ARCHIVES,allocator_sha256=JEM_SHA,anchors=anchors,
                 controls=controls,records=[record],caller=caller,fde_count=len(controls_338),bodies_sha256=digest(b))
    return {"bodies.bin":b,"records.json":proof,"local.json":dict(inputs=inputs,builds=builds)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir",type=Path,required=True)
    parser.add_argument("--output-dir",type=Path)
    parser.add_argument("--strict-local",action="store_true")
    args = parser.parse_args()
    for name, content in inspect(args.target_dir).items():
        if not isinstance(content,bytes):
            content = (json.dumps(content,sort_keys=True,separators=(",",":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            (args.output_dir/name).write_bytes(content)
        elif name == "local.json":
            original = pinned(HERE/name,"8320b8ed9a88eb5b21e76ac69797f3867d447a990d003f14665a51938e5899c4")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content
        print(name,vt.digest(content))


if __name__ == "__main__":
    main()
