"""Predict using only unmeasured evidence, then open original and #115 records."""
import copy
import json
from pathlib import Path
import struct
import sys

from outside import logical_lsda_length
from controls import alternatives, challenge, equal, flips, reject
from predict import PC, DIGEST, WORK, TARGET, check, one, sha, word, compiler_sections, predict, dump
from templates import templates

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "tools")
from byte_progress import compare


def load(name):
    return json.loads((HERE/name).read_bytes())


def store(name, data, write):
    if not isinstance(data, bytes):
        data = (json.dumps(data, indent=2)+"\n").encode()
    if write:
        (HERE/name).write_bytes(data)
    else:
        equal((HERE/name).read_bytes(),data)


def resolve(link):
    if "path" not in link:
        return link
    value = json.loads(Path(link["path"]).read_bytes())
    for key in link["pointer"]:
        value = value[key]
    return value


def previous(old):
    src = old["source"]
    buf = Path(src["path"]).read_bytes()
    if src["encoding"] == "hex":
        buf = bytes.fromhex(buf.decode())
    else:
        equal(src["encoding"], "binary")
    n = old["end"]-old["start"]
    equal(n,src.get("length",n))
    data = buf[src["offset"]:src["offset"]+n]
    equal((len(data),sha(data)),(n,src["body_sha256"]))
    return data, resolve(old["relocations"])




SEALED="8623d304670f1b604a8992363cf242580875a477e0ccd19008b9cef63d1df603"


def predict_all():
    check(sha(TARGET.read_bytes())==DIGEST,"only #115")
    equal(templates(),load("templates.json"))
    result=load("prediction.json")
    check(sha((HERE/"prediction.json").read_bytes())==SEALED,"first prediction")
    for erase in (0x55,0xcc):
        forecast=dump(predict(erase))
        equal(sha(forecast),SEALED)
        print(f"PASS fill {erase:#x}, 15 simultaneous holdouts, prediction {SEALED}",flush=True)
    frames=load("frames.json")
    tested=challenge(result,frames)
    equal((tested["redacted_endpoints"],len(tested["damaged_references"])),(100,58))
    print("PASS additional CFI models, 100 denied endpoints and 58 damaged exterior references",flush=True)
    return result,frames,tested


def metadata(t,row,m):
    pc=row["start"]
    f=t.elf.frame(pc)
    equal((f["fde"],f["cie_va"],f["range"]),(m["frame"],m["cie"],row["end"]-pc))
    equal(t.elf.fdes[pc]["end"],row["end"])
    equal([list(x) for x in f["sites"] or []],m["sites"])
    ls=bytes.fromhex(m["lsda_hex"])
    cfi=bytes.fromhex(m["fde_hex"])
    options=m["fde_candidates"]
    ls_va=f["lsda_va"]
    actual=t.read(m["frame"],len(cfi))
    tests={}
    if ls:
        logical=logical_lsda_length(ls)
        equal(ls[:logical],f["lsda"])
        equal(ls[logical:],bytes(len(ls)-logical))
        for pos,b in options.items():
            address=int(pos,16)
            tests[pos]=[bytes.fromhex(b)==actual,t.read(address,len(ls))==ls]
            equal(tests[pos],[address==ls_va]*2)
        check(hex(ls_va) in options,"unknown LSDA")
    else:
        equal((ls_va,options),(None,{}))
    if len(options)>1:
        equal((row["role"],len(options)),("pairs",6))
        equal(cfi[17:21],bytes(4))
        equal(cfi[:17]+cfi[21:],actual[:17]+actual[21:])
        cfi=bytes.fromhex(options[hex(ls_va)])
    equal(cfi,actual)
    status={"any":"two disjoint matching visitor cohorts",
            "tree_collect":"compiler CFA and instruction-mapped LSDA",
            "uint":"published compiler CFA program"}.get(row["role"],"fresh ET_REL")
    check(t.read(m["cie"],len(m["cie_hex"])//2).hex()==m["cie_hex"],"CIE")
    records={}
    count=0
    for label,addr,buf in [("index",m["row"],bytes.fromhex(m["search_hex"])),
                           ("fde",m["frame"],cfi),("lsda",ls_va,ls)]:
        if not buf:
            continue
        count+=flips(buf,t.read(addr,len(buf)),1)
        for d in (-1,1):
            reject(lambda:equal(t.read(addr+d,len(buf)),buf),"shifted unwind")
        conditional=len(options)>1 and label!="index"
        basis=("exterior search index" if label=="index" else
               "address distinguished after reveal" if conditional else status)
        records[label]=dict(address=addr,length=len(buf),bytes_hex=buf.hex(),sha256=sha(buf),
                            data_size=(logical_lsda_length(buf) if label=="lsda" else len(buf)),
                            status=basis,conditional=conditional)
    return records,dict(metadata_low_bit_flips=count,lsda_tests=tests)


def signature(fields):
    return [(f["offset"],f.get("kind",f.get("type")),f["addend"],f.get("width",4)) for f in fields]


def bind(pc,raw,fields,unsettled):
    proposed=bytearray(raw)
    for f in fields:
        o=f["offset"]
        equal(proposed[o:o+4],bytes(4))
        val=f["symbol_base"]+f["addend"]-pc-o
        equal((val,pc+o+4+val),(f["word"],f["to"]))
        if o not in unsettled:
            struct.pack_into("<i",proposed,o,val)
    return bytes(proposed)


def compare_all(result,frames,tested,write):
    sys.path.insert(0,str(WORK/"RE-009-i3910-storage-reference-check"))
    import refs
    t=refs.Target()
    roots,obj=compiler_sections()
    prior=load("previous.json")
    equal([r["start"] for r in prior],list(PC.values()))
    records,controls=[],{}
    placed=bytearray()
    for r,old in zip(result["records"],prior,strict=True):
        pc=r["start"]
        role=r["role"]
        raw=bytes.fromhex(roots[role]["body"])
        n=len(raw)
        code=t.elf.body(pc,n)
        equal((pc,pc+n,pc+n,"node115",sha(code)),
              (old["start"],old["end"],r["end"],old["target"],old["target_body_sha256"]))
        oldest=old
        while "prior_candidate" in oldest:
            oldest=oldest["prior_candidate"]
        original,all_fields=previous(oldest)
        equal(raw,original)
        equal(signature(all_fields),signature(r["fields"]))
        before,fields=previous(old)
        check(set(signature(fields))<=set(signature(all_fields)),"previous field provenance")
        compiler=compare(raw,code,all_fields)
        history=compare(before,code,fields)
        forecast=bind(pc,raw,r["fields"],set())
        equal(forecast.hex(),r["placed_hex"])
        initial=compare(forecast,code,[])
        unsettled={452,1762} if role=="any" else set()
        remaining=[x for x in fields if x["offset"] in unsettled]
        equal({x["offset"] for x in remaining},unsettled)
        unequal={f["offset"] for f in r["fields"] if word(code,f["offset"])!=f["word"]}
        equal(unequal,unsettled)
        candidate=bind(pc,raw,r["fields"],unsettled)
        after=compare(candidate,code,remaining)
        check(compiler["relocation_qualified"] and history["relocation_qualified"]
              and after["relocation_qualified"] and after["raw_equal"]== (not unsettled),"unaccounted mismatch")
        check(after["raw_equal_bytes"]>history["raw_equal_bytes"],"no genuine gain")
        # Previously claimed bytes and all non-fields must be identical.
        changed={i for i,(a,b) in enumerate(zip(before,candidate,strict=True)) if a!=b}
        check(changed<={x["offset"]+i for x in fields for i in range(4)},"regression")
        m=frames.get(role,r["frame"])
        meta,tests=metadata(t,r,m)
        tests.update(alternatives(r,code,candidate,unsettled,roots,result))
        if unsettled:
            equal(initial["raw_equal_bytes"],2232)
            equal(after["relocation_bytes"],8)
            test=result["witnesses"]["visitor"]["alternate"]
            # This is a post-reveal comparison only. Do not use the winning
            # permutation to populate any candidate field.
            amended=bytearray(forecast)
            for o in unsettled:
                struct.pack_into("<i",amended,o,test[str(o)]-pc-o-4)
                equal(candidate[o:o+4],bytes(4))
                check(not compare(candidate,code,[f for f in remaining if f["offset"]!=o])[
                    "relocation_qualified"],"missing mask not rejected")
            equal(amended,code)
            tests["swapped_only_after_reveal"]=dict(correct=True,credited=False,fields=sorted(unsettled))
        for d in (-1,1):
            check(not compare(candidate,t.read(pc+d,n),remaining)["relocation_qualified"],"shifted code")
        reject(lambda:compare(candidate[:-1],code,remaining),"truncated function")
        controls[hex(pc)]=tests
        row=dict(id=old["id"],component=old["component"],dependency=old["dependency"],start=pc,end=pc+n,
            role=role,source_offset=len(placed),source_length=n,source_body_sha256=sha(candidate),
            target_body_sha256=sha(code),target_hex=code.hex(),raw_equal=after["raw_equal_bytes"],
            old_raw_equal=history["raw_equal_bytes"],raw_equal_gain=after["raw_equal_bytes"]-history["raw_equal_bytes"],
            placed_relocations=len(all_fields)-len(remaining),surviving_relocations=len(remaining),
            newly_placed=len(fields)-len(remaining),non_relocation_diffs=0,relocations=remaining,
            metadata=meta,sites=m["sites"],et_rel=compiler,prior=history,after=after,first_forecast=initial,
            rejected_offsets=sorted(unsettled),fields=[f for f in r["fields"] if f["offset"] not in unsettled])
        records.append(row)
        placed+=candidate
        print(f"{pc:#x} {role} object {compiler['raw_equal_bytes']} prior {history['raw_equal_bytes']} "
              f"forecast {initial['raw_equal_bytes']} placed {row['raw_equal']}/{n} open {len(remaining)}")
    totals={k:sum(r[k] for r in records) for k in ("source_length","raw_equal","old_raw_equal","raw_equal_gain",
                                                  "placed_relocations","surviving_relocations","newly_placed")}
    stats={name:{k:sum(r[name][k] for r in records) for k in ("raw_equal_bytes","relocation_bytes",
                "equal_non_relocation_bytes","non_relocation_bytes")} for name in ("et_rel","prior","after")}
    tests={k:sum(v[k] for v in controls.values()) for k in ("code_bit_flips","metadata_low_bit_flips","wrong_fields")}
    sizes={k:sum(r["metadata"].get(k,{}).get("length",0) for r in records) for k in ("index","fde","lsda")}
    sizes["lsda_logical"]=sum(r["metadata"].get("lsda",{}).get("data_size",0) for r in records)
    sizes["call_sites"]=sum(len(r["sites"]) for r in records)
    equal(list(totals.values()),[7246,7238,6877,361,131,2,97])
    equal(list(tests.values()),[57904,1268,573])
    equal(list(sizes.values()),[120,968,180,168,24])
    print("PASS",totals)
    print("PASS",stats)
    print("PASS metadata",sizes,"one conditional LSDA address, 76 disjoint writer bytes")
    print("PASS controls",tests)
    supplemental=frames["uint"]
    payload=bytes.fromhex(supplemental["search_hex"]+supplemental["fde_hex"])
    equal(len(payload),76)
    store("unwind.bin",payload,write)
    store("placed.bin",bytes(placed),write)
    store("comparison.json",dict(target_sha256=DIGEST,records=records,totals=totals,
          stages=stats,metadata_totals=sizes,placed_sha256=sha(placed),prediction_sha256=SEALED),write)
    store("controls.json",dict(outside=tested,subjects=controls,totals=tests),write)


if __name__=="__main__":
    write=sys.argv[1:]==["--record"]
    check(write or len(sys.argv)==1,"usage: replay.py [--record]")
    result,frames,tested=predict_all()
    compare_all(result,frames,tested,write)

