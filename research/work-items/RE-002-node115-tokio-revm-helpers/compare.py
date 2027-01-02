"""Compare two REVM 41.0.0 internal instruction helpers on Linux x86-64 node #115."""
from pathlib import Path
from hashlib import sha256
from elftools.elf.elffile import ELFFile
import argparse
import capstone
import importlib.util
import io
import json
import sys

if not __debug__:
    raise RuntimeError("Run without -O")

HERE = Path(__file__).resolve().parent
KECCAK = Path("research/work-items/RE-002-node115-tokio-revm-keccak")
PIN = "b816569ac9e31c4ad04a405da30cc032c0dca4c050ea9c7dd2644d71501572c4"


def digest(raw):
    return sha256(raw).hexdigest()


def pin(name,sha):
    content = name.read_bytes()
    assert digest(content) == sha, name
    return content


for line in pin(KECCAK/"MANIFEST.sha256",PIN).decode().splitlines():
    sha,path = line.split("  ",1)
    pin(KECCAK/path,sha)
sys.path.insert(0,str(KECCAK))
spec = importlib.util.spec_from_file_location("keccak",KECCAK/"compare.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
ctl,vt = probe.control,probe.vt
ACCOUNT = "load_account"
MEMORY = "get_memory_input_and_out_ranges"
JOURNAL = "load_account_optional"
GROW = "resize_memory_cold"
EXPECTED = {
    ACCOUNT: (0x2991160,295,283,(0x31,0x3b,0x3c,0x3f)),
    MEMORY: (0x29998f0,525,509,(0xf1,0xf2,0xf4,0xfa)),
}
CALLEES = {
    ACCOUNT: (0x2990fe0,0x2991160,0x432edd0,0x432ef50,0x4f02780),
    MEMORY: (0x29998f0,0x29998f0,0x4336dd0,0x4336dd0,0x4f06750),
}


def classify(name):
    for role in (ACCOUNT,MEMORY,JOURNAL,GROW):
        if f"{len(role)}{role}17h" in name:
            return role
    if name.startswith("_ZN16revm_interpreter12instructions"):
        return "opcode"


def compiler(root,version,tag,inputs):
    folder = root/version/tag
    info = inputs["builds"][version]["cases"][tag]
    slots,meta,_ = probe.probe(folder,info)
    sections = vt.objects(sorted(folder.glob("*.o")),classify)
    parts,methods,callers = {},{},{}
    for method,code in sections:
        key = method["family"]
        if key == "opcode":
            callers[method["section"]] = method,code
            continue
        assert key not in methods and method["section"] == (".text.unlikely." if key==GROW else ".text.")+method["symbol"]
        assert ("revm_context7journal" if key == JOURNAL else "revm_interpreter") in method["symbol"]
        method.update(length=len(code),body_sha256=digest(code))
        parts[key],methods[key] = code,method
    assert set(parts) == ({ACCOUNT,MEMORY,JOURNAL,GROW} if tag=="boxed" else {MEMORY,GROW})
    meta["helpers"] = methods
    return parts,meta,slots,callers


def first_call(body,start):
    decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    decoder.detail = True
    for ins in decoder.disasm(body,start):
        if ins.mnemonic=="call" and ins.operands[0].type == capstone.x86.X86_OP_IMM:
            assert ins.bytes[0] == 0xe8 and ins.size==5
            return ins.address+1-start,ins.operands[0].imm
    raise AssertionError(hex(start))


def callers(target,bases,slots,opcodes,role,method):
    records = []
    for op in EXPECTED[role][3]:
        section,code = slots[op]
        caller,body = opcodes[section]
        assert code == body
        call, = [r for r in caller["relocations"] if r["symbol"].removeprefix(".text.") == method["symbol"]]
        p = call["offset"]
        assert call["kind"] == 4 and call["addend"] == -4 and code[p-1] == 0xe8
        for a,expected in zip(bases,CALLEES[role],strict=True):
            u = target.rel[a+op*8]
            native = target.body(u)
            q,dest = first_call(native,u)
            assert dest == expected == ctl.field(native,u,q)
            record = dict(opcode=op,table=a,caller=u,target_body_sha256=digest(native),native_length=len(native),
                          native_call=q,callee=dest,callee_length=len(target.body(dest)),
                          compiler_call=p,compiler_length=len(code),compiler_sha256=digest(code))
            if op in (0x31,0x3b,0x3f):
                assert p==q and len(code)==len(native)
                chk = vt.compare(code,native,vt.bare(caller["relocations"]))
                assert chk["relocation_qualified"]
                record.update(comparison=chk)
            else:
                assert len(code)!=len(native)
            records.append(record)
    assert len(records)==20
    return records


def observe(target,folder,method,start,methods,parts):
    native = target.body(start)
    elf = ELFFile(io.BytesIO(pin(folder/method["object"],method["object_sha256"])))
    rela = elf.get_section_by_name(".rela"+method["section"])
    syms = elf.get_section(rela["sh_link"])
    edges = []
    for field,rel in zip(method["relocations"],rela.iter_relocations(),strict=True):
        p,k = field["offset"],field["kind"]
        assert (p,k,-4) == (rel["r_offset"],rel["r_info_type"],rel["r_addend"])
        symbol = syms.get_symbol(rel["r_info_sym"])
        address = ctl.field(native,start,p)
        edge = dict(offset=p)
        if k == 2:
            if start == 0x2991160:
                assert native[p-4:p] in (b"\x66\x0f\x74\x0d",b"\x66\x0f\x74\x05")
                offset = symbol["st_value"]
                data = elf.get_section(symbol["st_shndx"]).data()[offset:offset+16]
                assert data == target.read(target.ro,address,16)
                edge.update(address=address,constant_hex=data.hex())
            else:
                edge.update(probe.location(target,elf,symbol,address))
                assert edge["position"] == [50,16]
                assert edge["path"] == "revm-interpreter/src/instructions/contract/call_helpers.rs"
        else:
            if k == 4:
                assert native[p-1] == 0xe8 and address == 0x2971760
                dest,helper = address,JOURNAL
            else:
                assert k == 9 and native[p-2:p] == b"\xff\x15"
                dest = target.rel[address]
                edge["slot"] = address
                helper = GROW if dest==0x45244c0 else None
            actual = target.body(dest)
            edge.update(callee=dest,target_length=len(actual),target_sha256=digest(actual))
            if helper:
                assert field["symbol"].removeprefix(".text.") == methods[helper]["symbol"]
                code = parts[helper]
                edge.update(compiler_length=len(code),compiler_sha256=digest(code),helper=helper)
                if helper == JOURNAL:
                    assert (len(code),len(actual)) == (234,296)
                else:
                    assert address==0x64e6de0 and len(code)==len(actual)==414
                    chk = vt.compare(code,actual,vt.bare(methods[helper]["relocations"]))
                    assert chk["relocation_qualified"] and chk["raw_equal_bytes"]==378
                    edge["comparison"] = chk
            else:
                assert dest == 0x1681da0 and "panic_const_add_overflow" in symbol.name
        edges.append(edge)
    if start==0x2991160:
        assert edges[2]["constant_hex"]+edges[1]["constant_hex"] == (
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    return edges


def inspect(root):
    inputs = json.loads((root/"inputs.json").read_bytes())
    assert inputs["files"]==probe.FILES and inputs["archives"]==probe.ARCHIVES
    target = vt.Image(Path("artifacts/node/115/hl-node"),vt.TARGET)
    builds,controls = {},[]
    for v in probe.VERSIONS:
        builds[v] = {}
        for tag in probe.CASES:
            parts,meta,slots,ops = compiler(root,v,tag,inputs)
            builds[v][tag] = meta
            if tag == "boxed":
                if v == "0.1.8":
                    primary,methods,table,opcodes = parts,meta["helpers"],slots,ops
                else:
                    for key in EXPECTED:
                        assert parts[key]==primary[key]
                        assert vt.bare(meta["helpers"][key]["relocations"]) == vt.bare(methods[key]["relocations"])
            else:
                assert len(parts[MEMORY])==509
                fields = vt.bare(meta["helpers"][MEMORY]["relocations"])
                for u in (0x4336dd0,0x4f06750):
                    assert vt.compare(parts[MEMORY],target.body(u),fields)["relocation_qualified"]
            controls.append(dict(version=v,variant=tag,lengths={k:len(x) for k,x in parts.items()},
                                 hashes={k:digest(x) for k,x in parts.items()}))
    bases = list(ctl.locate(target,table))
    assert tuple(bases)==ctl.TABLES
    tables = []
    for base in bases:
        refs,markers = ctl.trace(target,base)
        assert all(markers == b["markers"] for cases in builds.values() for b in cases.values())
        assert all(target.rel[base+8*i] in target.frames for i in range(256))
        tables.append(dict(base=base,metadata=refs,locations=markers))
    print("Five 256-entry tables, 64 anchor bodies, four source positions each")
    packed,records = bytearray(),[]
    for role,(u,n,raw,_) in EXPECTED.items():
        body,method = primary[role],methods[role]
        native = target.body(u)
        fields = vt.bare(method["relocations"])
        assert len(native)==len(body)==n and len(fields) == (3 if role==ACCOUNT else 4)
        chk = vt.compare(body,native,fields)
        assert chk["relocation_qualified"] and chk["raw_equal_bytes"] == raw
        vt.negative_controls(body,native,fields)
        assert not vt.compare(body,target.read(target.text,u+1,n),fields)["relocation_qualified"]
        sites = [v for v,end in target.frames.items() if end-v==n]
        assert [v for v in sites if vt.compare(body,target.body(v),fields)["relocation_qualified"]] == [u]
        linked = callers(target,bases,table,opcodes,role,method)
        obs = observe(target,root/"0.1.8"/"boxed",method,u,methods,primary)
        records.append(dict(id=f"node115-tokio-revm-helpers-{u:x}",role=role,start=u,end=target.frames[u],
                            source_body_sha256=digest(body),target_body_sha256=digest(native),source_offset=len(packed),
                            same_size_fdes=len(sites),comparison=chk,relocations=fields,callers=linked,observations=obs))
        packed.extend(body)
        print(hex(u),role,raw,"of",n,"raw,",len(fields),"unresolved fields. Unique among",len(sites),"same-size FDEs")
        print(sum(x["callee"]==u for x in linked),"direct opcode callers,",
              sum("comparison" in x for x in linked),"of 20 caller controls match outside relocations")
    assert len(packed)==820
    print("Journal load helper remains unequal, 234 compiled and 296 native. Resize helper agrees 378/414")
    print("Rejected 792 one-bit literal mutations, seven field omissions and two one-byte shifts")
    proof = dict(target_sha256=target.sha,prior_manifest=PIN,controls=controls,tables=tables,records=records,
                 bodies_sha256=digest(packed))
    return {"bodies.bin":bytes(packed),"records.json":proof,"local.json":dict(inputs=inputs,builds=builds)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir",type=Path,required=True)
    parser.add_argument("--output-dir",type=Path)
    parser.add_argument("--strict-local",action="store_true")
    args = parser.parse_args()
    for name,content in inspect(args.target_dir).items():
        if not isinstance(content,bytes):
            content = (json.dumps(content,sort_keys=True,separators=(",",":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            (args.output_dir/name).write_bytes(content)
        elif name=="local.json":
            original = pin(HERE/name,"9689dbb8292cd3434392c840bd35580e11a41130a56a26a684b01fc78d55e26a")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content
        print(name,digest(content))


if __name__ == "__main__":
    main()
