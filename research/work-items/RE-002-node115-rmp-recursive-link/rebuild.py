"""Link recursive any_inner functions and four two-field any_num helpers."""
import argparse
import csv
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
G = runpy.run_path(str(PACKET.parent/"RE-002-node115-rmp-inner-shared-link/rebuild.py"))
S,T = G["S"],G["T"]
read,digest,require,fields = (S[k] for k in ("read","digest","require","fields"))


def compare(args):
    p,tables,archive = G["load"](args.deps,args.tables)
    numeric = {int(r["start"],16):r for r in csv.DictReader((args.tables/"placements.tsv").read_text(encoding="utf-8").splitlines(),
                                                          delimiter="\t") if r["remaining_relocations"]=="1"}
    require(len(numeric)==4,"four numeric functions with one field beyond the table")
    tables.update(numeric)
    source = PACKET.parent/"RE-002-node115-rmp-serde-json-monomorph-census/census.json"
    for row in json.loads(source.read_bytes())["windows"]:
        if row["start"] in numeric:
            p.rows[row["start"]] = row
    partial = (G["PACKET"]/"partial-comparison.json").read_bytes()
    require(digest(partial)=="a596c6498703bb186fa35445e7026a7c5259abd11717105a2e146de696280c0a","prior shared-field result")
    callers = {r["id"]:r for r in json.loads(partial)["records"] if len(r["unresolved_offsets"])==1}
    wanted = {v:r for v,r in p.rows.items() if r["id"] in callers or v in numeric}
    require(len(wanted)==7,"four numeric and three recursive")
    # Recompute the outside references excluding the numeric functions too.
    p.labels,_,_ = S["external_refs"](p.text,p.rows,set())
    output,records = bytearray(),[]
    for va,row in sorted(wanted.items()):
        obj,sym,body,refs = G["source"](p,row)
        table = tables[va]
        base = int(table["table"],16)
        pos = int(table["table_offset"])
        size = int(table["cells"])*4
        data = archive[pos:pos+size]
        require(table["id"]==row["id"] and digest(data)==table["table_sha256"] and
                p.ro[base-p.base:base-p.base+size]==data,"independent switch table")
        links = []
        placed,prior,control = bytearray(body),bytearray(body),bytearray(body)
        for j,k,a,s in refs:
            role,value = G["classify"](p,obj,sym,k,s)
            support = None
            if role=="switch":
                addr = base
            elif role=="recursive":
                addr = va
            elif isinstance(value,list):
                addr,support = S["closest_reference"](p.labels,value,va)
                G["check_lea"](p,support,addr)
            elif role=="unresolved":
                require(k==9 and "7any_num17h" in s.name,"any_num GOT")
                owner,t,hits = p.function(obj,s)
                dst, = hits
                callee = owner.get_section(t["st_shndx"]).data()
                require(dst in numeric and dst!=va and
                        digest(callee)==p.rows[dst]["source_body_sha256"],"independent numeric body")
                role,addr,support = "any_num",p.slot_for(dst),dst
            else:
                addr = value
            require(k in (2,4,9) and body[j:j+4]==bytes(4),"source field")
            struct.pack_into("<i",placed,j,addr+a-va-j)
            struct.pack_into("<i",control,j,addr+8+a-va-j)
            if role=="switch" or (va not in numeric and role!="any_num"):
                struct.pack_into("<i",prior,j,addr+a-va-j)
            links.append(dict(offset=j,kind=k,addend=a,name=role,destination=addr,support=support))
        native = read(p.text,va,len(body))
        before,previous = [sum(x==y for x,y in zip(b,native)) for b in (body,prior)]
        require(before==row["raw_equal_bytes"] and native==placed and
                all(control[j:j+4]!=native[j:j+4] for j,k,a,s in refs),"exact comparison and shifted controls")
        if va not in numeric:
            earlier = callers[row["id"]]
            require(digest(prior)==earlier["sha256"] and previous==earlier["after"],"same partial result")
        records.append(dict(id=row["id"],length=len(body),offset=len(output),symbol=sym.name,
                            sha256=digest(placed),unlinked_sha256=digest(body),before_raw_equal_bytes=before,
                            after_prior_placements=previous,control_mismatches=sum(x!=y for x,y in zip(control,native)),
                            fields=links))
        output.extend(placed)
    report = dict(target_sha256=S["TARGET"],records=records)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--tables",type=Path,default=G["TABLES"])
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
