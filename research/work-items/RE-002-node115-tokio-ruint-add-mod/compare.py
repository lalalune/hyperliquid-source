"""Compare two independent ruint add_mod sections and their REVM callers on Linux #115."""
import argparse
import importlib.util
import io
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile

from build import ARCHIVES, CASES, HERE, SOURCES, digest, pinned

CONTROL = Path("research/work-items/RE-002-node115-tokio-revm-control-raw")
reader = CONTROL/"compare.py"
pinned(reader,"2fb06f58ef7635c27ac775f2aa51e56d925993a94dabee11d8791a73797dd6dd")
spec = importlib.util.spec_from_file_location("control",reader)
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)
vt = control.vt
ADD = 8
EXP = 10
CALLERS = [(0x298fb20,182,0x81,0x29fe430,0x298f6a0,0x111,0x29fcfb0),
           (0x432d650,213,0xa0,0x43c38a0,0x432d1d0,0x10e,0x43bec00)]
DIVISIONS = [("div_rem_by_ref",0x64dfb80,0x144dde0,5874,5735),
             ("div_rem_bits_plus_one",0x64e6f50,0x43c1f50,6477,6333)]


def classify(name):
    if not name.startswith("_ZN5ruint"):
        return
    for role in ("add_mod","wrapping_pow","div_rem_by_ref","div_rem_bits_plus_one"):
        if f"{len(role)}{role}17h" in name:
            return role


def native(target):
    previous = json.loads(pinned(CONTROL/"records.json","4e207282b9429df965a17db0aec96a4c9e0dae40431b9f4d834620369147f508"))
    assert previous["target_sha256"] == target.sha
    tables = []
    for base,prior in zip(control.TABLES,previous["tables"],strict=True):
        sites = [target.rel[base+i*8] for i in range(256)]
        assert base == prior["base"] and sites == prior["sites"] and all(u in target.frames for u in sites)
        refs,tags = control.trace(target,base)
        assert {str(i):p for i,p in tags.items()} == prior["locations"]
        assert {str(i):p for i,p in refs.items()} == prior["metadata"]
        assert sites.count(sites[ADD]) == sites.count(sites[EXP]) == 1
        tables.append(dict(base=base,slots={ADD:sites[ADD],EXP:sites[EXP]}))
    entries = []
    for j,(caller,size,p,start,power,q,other) in enumerate(CALLERS):
        bases = [t["base"] for t in tables if t["slots"][ADD] == caller]
        assert bases == list(control.TABLES[2*j:2*j+2])
        assert bases == [t["base"] for t in tables if t["slots"][EXP] == power]
        code = target.body(caller)
        assert len(code) == size and code[p] == 0xe8 and control.field(code,caller,p+1) == start
        exp = target.body(power)
        assert exp[q] == 0xe8 and control.field(exp,power,q+1) == other
        assert len(target.body(start)) == 343 and len(target.body(other)) == 655
        entries.append(dict(caller=caller,offset=p,caller_sha256=vt.digest(code),start=start,tables=bases,
                            exp=power,exp_offset=q,other=other,other_sha256=vt.digest(target.body(other))))
    print("Two direct ADDMOD calls, four referencing tables, all five 256-slot tables and 20 source positions checked")
    return tables,entries


def program(folder,meta,tag):
    assert [meta["version"],meta["units"]] == list(CASES[tag])
    paths = sorted(folder.glob("*.o"))
    assert {p.name:digest(p) for p in paths} == meta["objects"] and digest(folder/"run") == meta["linked_sha256"]
    elf = ELFFile(io.BytesIO((folder/"run").read_bytes()))
    assert elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_DYN"
    sym = elf.get_section_by_name(".symtab")
    text = elf.get_section_by_name(".text")
    rel = {r["r_offset"]:r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8}
    systems,records = {},{}
    for crate in ("batch","calc"):
        data = vt.objects([p for p in paths if p.name.startswith(f"run.lib{crate}.")],classify)
        assert len(data) == 4 and len({m["family"] for m,_ in data}) == 4
        methods = {m["family"]:m for m,_ in data}
        bodies = {m["family"]:b for m,b in data}
        for row,body in data:
            role = row["family"]
            symbol, = sym.get_symbol_by_name(row["symbol"])
            va = symbol["st_value"]
            assert symbol["st_size"] == len(body) and elf.get_section(symbol["st_shndx"]).name == ".text"
            row.update(address=va,body_sha256=vt.digest(body),length=len(body))
            if role == "add_mod":
                assert symbol["st_info"]["bind"] == "STB_LOCAL"
                offset = va-text["sh_addr"]
                linked = text.data()[offset:offset+len(body)]
                assert vt.compare(body,linked,vt.bare(row["relocations"]))["relocation_qualified"]
                row["linked_sha256"] = vt.digest(linked)
        add = methods["add_mod"]
        for field,(role,*_) in zip(add["relocations"],DIVISIONS,strict=True):
            assert field["symbol"] == methods[role]["symbol"]
            got = control.field(linked,add["address"],field["offset"])
            assert rel[got] == methods[role]["address"]
        records[crate] = methods
        systems[crate] = bodies,linked
    a,b = [v["add_mod"] for v in records.values()]
    assert all(a[k] != b[k] for k in ("object","symbol","address"))
    return systems,records


def inspect(root):
    inputs = json.loads((root/"inputs.json").read_bytes())
    assert inputs["archives"] == ARCHIVES and inputs["sources"] == SOURCES
    target = vt.Image(Path("artifacts/node/115/hl-node"),vt.TARGET)
    tables,entries = native(target)
    records,controls,helpers,builds = [],[],{},{}
    packed = bytearray()
    for tag in CASES:
        systems,builds[tag] = program(root/tag,inputs["cases"][tag],tag)
        for crate,entry in zip(("batch","calc"),entries,strict=True):
            local,linked = systems[crate]
            item = builds[tag][crate]
            method = item["add_mod"]
            code = local["add_mod"]
            u = entry["start"]
            observed = target.body(u)
            fields = vt.bare(method["relocations"])
            assert fields == [dict(offset=p,width=4,addend=-4,kind=9) for p in (206,313)]
            check = vt.compare(code,observed,fields)
            link_check = vt.compare(linked,observed,fields)
            assert not link_check["raw_equal"] and not check["raw_equal"]
            assert check["relocation_qualified"] == link_check["relocation_qualified"] == (tag != "single")
            method["linked_comparison"] = link_check
            if tag == "single":
                assert check["non_relocation_difference_offsets"] == list(range(186,196))
            else:
                assert check["raw_equal_bytes"] == 335
            power = local["wrapping_pow"]
            assert len(power) == (653 if tag == "earlier" else 654)
            controls.append(dict(tag=tag,crate=crate,start=u,body_sha256=vt.digest(code),comparison=check,
                                 exponent_length=len(power),exponent_sha256=vt.digest(power),target_exponent_length=655))
            print(tag,crate,hex(u),check["raw_equal_bytes"],"of 343 raw, EXP helper",len(power),"vs 655")
            if tag != "current":
                continue
            assert not vt.compare(code,target.read(target.text,u+1,len(code)),fields)["relocation_qualified"]
            assert len(code) != len(target.body(entry["other"]))
            vt.negative_controls(code,observed,fields)
            edges = []
            for field,(role,slot,callee,n,equal) in zip(fields,DIVISIONS,strict=True):
                p = field["offset"]
                assert code[p-2:p+4] == b"\xff\x15"+bytes(4)
                assert control.field(observed,u,p) == slot and target.rel[slot] == callee
                candidate,body = local[role],target.body(callee)
                assert len(candidate) == len(body) == n
                rel = vt.bare(item[role]["relocations"])
                helper = vt.compare(candidate,body,rel)
                assert helper["relocation_qualified"] and helper["raw_equal_bytes"] == equal
                proof = dict(start=callee,source_sha256=vt.digest(candidate),target_sha256=vt.digest(body),
                             comparison=helper,fields=rel)
                assert helpers.setdefault(role,proof) == proof
                edges.append(dict(offset=p,slot=slot,callee=callee,role=role))
            records.append(dict(id=f"node115-tokio-ruint-add-mod-{u:x}",role="add_mod",variant=crate,
                                start=u,end=target.frames[u],source_offset=len(packed),source_body_sha256=vt.digest(code),
                                target_body_sha256=vt.digest(observed),entry=entry,comparison=check,
                                relocations=fields,observations=edges))
            packed.extend(code)
    assert len(packed) == 686 and packed[:343] == packed[343:]
    print("670/686 raw across two distinct functions, four unresolved GOTPCREL fields")
    print("Rejected 670 literal mutations, four field omissions, two shifts and two wrong-role helpers")
    print("Checked 5735/5874 and 6333/6477 in the existing division helpers, no new helper credit")
    proof = dict(target_sha256=target.sha,tables=tables,records=records,helpers=helpers,controls=controls,
                 bodies_sha256=vt.digest(packed),archives=ARCHIVES)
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
        elif name == "local.json":
            original = pinned(HERE/name,"ed5915c31226a6a03291a8a6313eea4e74c8c4c66e632b086792b3c799ace409")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content
        print(name,vt.digest(content))


if __name__ == "__main__":
    main()
