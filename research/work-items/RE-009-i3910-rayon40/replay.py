"""Predict using only unmeasured evidence, then open original and #115 records."""
import copy
import json
from pathlib import Path
import struct
import sys

from outside import logical_lsda_length
from controls import alternatives, challenge, equal, flips, reject
from predict import PC, instructions, DIGEST, WORK, check, one, run, sha, word

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "tools")
from byte_progress import compare


def load(name):
    return json.loads((HERE/name).read_bytes())


def store(name, data, write):
    if not isinstance(data, bytes):
        data = (json.dumps(data, indent=2, sort_keys=True)+"\n").encode()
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



def metadata(t, plan, payload):
    m = plan["metadata"]
    pc = plan["start"]
    f = t.elf.frame(pc)
    equal([f["range"],f["cie_va"],f["fde"]],[len(plan["placed"])//2,m["cie"],m["frame"]])
    equal([list(s) for s in f["sites"] or []],m["call_sites"])
    logical = f["lsda"] or b""
    raw = bytes.fromhex(m["lsda_hex"])
    logical_size = logical_lsda_length(raw) if raw else 0
    equal(len(logical),logical_size)
    equal(raw,logical+bytes(len(raw)-logical_size))
    equal(t.read(m["cie"],len(m["cie_hex"])//2),bytes.fromhex(m["cie_hex"]))
    options = m["lsda_options"]
    if raw:
        check(f["lsda_va"] in options,"missing LSDA option")
        equal(set(m["fde_candidates"]),set(map(hex,options)))
    else:
        equal((f["lsda_va"],options),(None,[]))
    conditional = len(options)>1
    original = bytes.fromhex(m["fde_hex"])
    if conditional:
        equal((plan["key"],len(options),original[17:21]),("list",19,bytes(4)))
        actual = t.read(m["frame"],len(original))
        equal(original[:17]+original[21:],actual[:17]+actual[21:])
    tests = {}
    for other in options:
        b = bytearray(original)
        struct.pack_into("<i",b,17,other-m["frame"]-17)
        equal(b.hex(),m["fde_candidates"][hex(other)])
        tests[hex(other)] = [b == t.read(m["frame"],len(b)),raw == t.read(other,len(raw))]
        equal(tests[hex(other)],[other == f["lsda_va"]]*2)
    result = {}
    count = 0
    for name,addr,field in [("index",m["row"],"search_hex"),("fde",m["frame"],"fde_hex"),
                            ("lsda",f["lsda_va"],"lsda_hex")]:
        b = bytes.fromhex(m[field])
        if not b:
            continue
        status = "independent"
        if conditional and name in ("fde","lsda"):
            status = "address selected after reveal"
            if name=="fde":
                b = bytes.fromhex(m["fde_candidates"][hex(f["lsda_va"])])
        n = len(b)
        content = t.read(addr,n)
        count += flips(b,content,1)
        for delta in (-1,1):
            reject(lambda: equal(t.read(addr+delta,n),b),"slid descriptor")
        size = logical_size if name=="lsda" else n
        r = dict(address=addr,length=n,bytes_hex=b.hex(),sha256=sha(b),data_size=size,status=status)
        if plan["key"]!="list":
            equal(status,"independent")
            r["data_source_offset"] = len(payload)
            payload += b[:size]
        result[name] = r
    result["lsda_options"] = options
    result["unresolved_fde_offsets"] = list(range(17,21)) if conditional else []
    return result,dict(metadata_low_bit_flips=count,lsda_alternatives_after_reveal=tests)


def list_reference(target, result, obj):
    import verify
    import refs
    rows = load("records.json")
    r = one(rows)
    verify.check(target,r)
    plan = result["plans"][hex(PC["list"])]
    equal((r["start"],r["body"],r["sha256"]),(hex(PC["list"]),plan["placed"],sha(bytes.fromhex(obj["body"]))))
    equal(r["symbol"],obj["symbol"].rsplit("17h",1)[0])
    for j,(f,prior) in enumerate(zip(plan["fields"],r["fields"],strict=True)):
        equal((prior["offset"],prior["kind"],prior["delta"]),(f["offset"],f["kind"],0))
        check(prior["class"] in refs.SAME,"direct class")
        corrupted = copy.deepcopy(r)
        corrupted["fields"][j]["to"] = "0x0"
        reject(lambda:verify.check(target,corrupted),"changed direct reference")
    print("PASS unchanged reference checker",verify.summary(rows))
    return dict(checked_fields=len(r["fields"]),wrong_referents_rejected=len(r["fields"]))


def field_audit(plan,old,raw,code):
    for f,g in zip(plan["fields"],old,strict=True):
        equal([f[k] for k in ("offset","kind","addend")],[g[k] for k in ("offset","kind","addend")])
        o = f["offset"]
        equal(word(code,o),f["word"])
        if f["kind"]==22:
            equal((g["relaxation"],g["target"]),("gottpoff-ie-le",f"tls:{f['to']}"))
            equal(code[o-3:o].hex(),f["opcode"])
            check(raw[o-3:o]!=code[o-3:o],"missing TLS relaxation")
            bad = bytearray(code)
            bad[o-1] ^= 1
            reject(lambda:compare(raw,bad,old),"wrong TLS register")
            continue
        equal(f["to"],plan["start"]+o+4+f["word"])
        if "destination" in g:
            equal(g["destination"],hex(f["to"]))
            if f["kind"]==9:
                equal(g["relative"],hex(f["callee"]))
        else:
            equal(g["target"],hex(f.get("callee",f["to"])))
            if f["kind"]==9:
                equal(g["slot"],hex(f["to"]))


def compare_all(result,objects,challenged,write):
    sys.path.insert(0,str(WORK/"RE-009-i3910-storage-reference-check"))
    import verify
    import refs
    target = refs.Target()
    direct = list_reference(target,result,objects["list"])
    old_rows = load("previous.json")
    equal([r["start"] for r in old_rows],list(PC.values()))
    records,negative = [],{}
    placed = b""
    payload = bytearray()
    for old in old_rows:
        pc = old["start"]
        plan = result["plans"][hex(pc)]
        key = plan["key"]
        raw = bytes.fromhex(objects[key]["body"])
        n = len(raw)
        equal((pc+n,target.elf.fdes[pc]["end"],old["target"]),(old["end"],old["end"],"node115"))
        code = target.elf.body(pc,n)
        pred = bytes.fromhex(plan["placed"])
        equal(pred,code)
        equal(sha(pred),plan["sha256"])
        equal(sha(code),old["target_body_sha256"])
        before,fields = previous(old)
        equal(before,raw)
        field_audit(plan,fields,raw,code)
        current = compare(raw,code,fields)
        after = compare(pred,code,[])
        check(current["relocation_qualified"] and after["raw_equal"],"whole body")
        meta,tests = metadata(target,plan,payload)
        tests.update(alternatives(plan,result | {"latch_tls":challenged["latch_tls"]},objects,code))
        if key=="list":
            old_body,old_fields = previous(old["prior_candidate"])
            historical = compare(old_body,code,old_fields)
            equal(historical["non_relocation_difference_offsets"],
                  [41,44,64,67,148,149,150,151,152,153,200,204,205,206,207,208,209,212])
            equal(historical["raw_equal_bytes"],198)
            tests["rejected_earlier_list"] = historical
        for delta in (-1,1):
            reject(lambda:equal(pred,target.read(pc+delta,n)),"shifted function")
        reject(lambda:compare(pred[:-1],code,[]),"truncated function")
        negative[hex(pc)] = tests
        prior = current["raw_equal_bytes"]
        records.append(dict(id=old["id"],component=old["component"],dependency=old["dependency"],start=pc,end=pc+n,
            role=key,source_offset=len(placed),source_length=n,source_body_sha256=sha(pred),
            target_body_sha256=sha(code),target_hex=code.hex(),raw_equal=n,old_raw_equal=prior,
            raw_equal_gain=n-prior,placed_relocations=len(fields),surviving_relocations=0,
            newly_placed=len(fields),non_relocation_diffs=0,relocations=[],fields=plan["fields"],
            metadata=meta,sites=plan["metadata"]["call_sites"],et_rel=current,prior=current,after=after))
        placed += pred
        print(f"{pc:#x} {key} prior {prior} placed {n}/{n} fields {len(fields)} sha256 {sha(pred)}")
    totals = {k:sum(r[k] for r in records) for k in ("source_length","raw_equal","old_raw_equal","raw_equal_gain",
                                                     "placed_relocations","surviving_relocations","newly_placed")}
    tests = {k:sum(r[k] for r in negative.values()) for k in ("code_bit_flips","metadata_low_bit_flips","wrong_fields")}
    spans = {k:sum(r["metadata"].get(k,{}).get("length",0) for r in records) for k in ("index","fde","lsda")}
    equal([len(placed),len(payload),totals["raw_equal"],totals["old_raw_equal"],totals["placed_relocations"]],
          [2807,305,2807,2603,50])
    equal([spans[k] for k in ("index","fde","lsda")],[32,308,68])
    sites = sum(len(r["sites"]) for r in records)
    equal(sites,8)
    equal(sum(r["prior"]["relocation_bytes"] for r in records),209)
    print("PASS",totals)
    print("PASS metadata",spans,"call sites",sites,"new logical bytes",len(payload))
    print("List FDE +17 pointer unresolved before reveal,",len(records[-1]["metadata"]["lsda_options"]),"options")
    print("PASS",tests,"corrupted direct referents",direct["wrong_referents_rejected"])
    store("placed.bin",placed,write)
    store("unwind.bin",bytes(payload),write)
    store("comparison.json",dict(target_sha256=DIGEST,records=records,totals=totals,placed_sha256=sha(placed),
             metadata_sha256=sha(payload),prediction_sha256=sha((HERE/"prediction.json").read_bytes())),write)
    store("controls.json",dict(outside=challenged,subjects=negative,totals=tests,direct=direct),write)


if __name__=="__main__":
    write = sys.argv[1:]==["--record"]
    check(write or len(sys.argv)==1,"usage: replay.py [--record]")
    objects = load("objects.json")
    result = run(objects)
    store("prediction.json",result,False)
    print("PASS simultaneous redactions",DIGEST)
    challenged = challenge(objects,result)
    equal((challenged["forbidden_endpoints"],len(challenged["damaged_outside_fields"])),(28,100))
    print("PASS 28 hidden endpoints, 100 damaged exterior fields, seven compiler swaps and exchanged folds")
    compare_all(result,objects,challenged,write)

