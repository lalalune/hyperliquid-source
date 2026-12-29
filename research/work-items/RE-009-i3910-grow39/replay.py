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


def metadata(t, plan, payload):
    m = plan["metadata"]
    pc = plan["start"]
    f = t.elf.frame(pc)
    equal([f["range"],f["cie_va"],f["fde"],f["lsda_va"]],
          [len(plan["placed"])//2,m["cie"],m["frame"],m["lsda_options"][0] if m["lsda_options"] else None])
    equal([list(s) for s in f["sites"] or []],m["call_sites"])
    logical = f["lsda"] or b""
    raw = bytes.fromhex(m["lsda_hex"])
    logical_size = logical_lsda_length(raw) if raw else 0
    equal(len(logical),logical_size)
    equal(raw,logical+bytes(len(raw)-logical_size))
    equal(t.read(m["cie"],len(m["cie_hex"])//2),bytes.fromhex(m["cie_hex"]))
    result = {}
    count = 0
    for name,addr,field in [("index",m["row"],"search_hex"),("fde",m["frame"],"fde_hex"),
                            ("lsda",f["lsda_va"],"lsda_hex")]:
        b = bytes.fromhex(m[field])
        if not b:
            continue
        n = len(b)
        content = t.read(addr,n)
        count += flips(b,content,1)
        for delta in (-1,1):
            reject(lambda: equal(t.read(addr+delta,n),b),"slid frame descriptor")
        size = logical_size if name == "lsda" else n
        r = dict(address=addr,length=n,bytes_hex=b.hex(),sha256=sha(b),data_size=size)
        if plan["key"] in ("dirs","files"):
            r["data_source_offset"] = len(payload)
            payload += b[:size]
        result[name] = r
    result["lsda_options"] = m["lsda_options"]
    checks = {}
    for other in m["lsda_options"]:
        b = bytearray.fromhex(m["fde_hex"])
        struct.pack_into("<i",b,17,other-m["frame"]-17)
        checks[hex(other)] = [b == t.read(m["frame"],len(b)),raw == t.read(other,len(raw))]
        equal(checks[hex(other)],[other == f["lsda_va"]]*2)
    return result,dict(metadata_low_bit_flips=count,lsda_alternatives_after_reveal=checks)



def crosscheck(target,result,objects):
    import refs
    import verify
    rows = load("records.json")
    aliases = load("nested.json")
    equal(len(rows),5)
    equal({r["start"] for r in rows},set(result["plans"]))
    equal([r["start"] for r in aliases],["0x1540a40"])
    challenges = 0
    zeros = {}
    for r in rows+aliases:
        verify.check(target,r)
        plan = result["plans"][r["start"]]
        role = "nested" if r in aliases else plan["key"]
        obj = objects[role]
        equal((r["symbol"],r["sha256"]),(obj["symbol"],sha(bytes.fromhex(obj["body"]))))
        # refs.windows is an independent comparison after prediction. It
        # intentionally leaves ambiguous aliases and some imported slots blank.
        group = bytes.fromhex(r["body"])
        left = []
        for j,(field,record) in enumerate(zip(plan["fields"],r["fields"],strict=True)):
            i = field["offset"]
            equal((record["offset"],record["kind"],record["delta"]),(i,field["kind"],0))
            check(record["class"] in refs.SAME,"direct class disagreement")
            if not word(group,i):
                left.append(i)
            else:
                equal(word(group,i),field["word"])
            bad = copy.deepcopy(r)
            bad["fields"][j]["to"] = "0x0"
            reject(lambda:verify.check(target,bad),"wrong direct reference")
            challenges += 1
        zeros[role] = left
    equal(zeros,dict(dirs=[31,264,735,759],files=[31,264,735,759],nested=[31,264,735,759],
                     grow=[],drop=[32,114],marker=[160,637,1457]))
    print("PASS independent references",verify.summary(rows))
    print("PASS duplicate excluded by caller",aliases[0]["symbol"])
    return dict(wrong_referents_rejected=challenges,direct_placeholders=zeros)


def marker_cases(target,result,obj):
    m = result["marker"]
    pc = PC["marker"]
    code = target.elf.body(pc,len(obj["body"])//2)
    table = bytes.fromhex(m["switch_hex"])
    address = m["switch_address"]
    flips_count = flips(table,target.read(address,len(table)),1)
    equal(sha(table),m["switch_sha256"])
    arms = [address+word(table,i)-pc for i in range(0,len(table),4)]
    equal(arms,obj["arms"])
    decoded = {i.address:i for i in instructions(code,0)}
    check(set(arms) <= decoded.keys() and decoded[1476].mnemonic=="ud2","switch geometry")
    literals = {int(k):(s,len(s)) for k,(s,merge,idx,pos) in obj["literals"].items() if s.isalnum()}
    words = {}
    for tag,arm in enumerate(arms):
        if arm==1476:
            continue
        at = arm+(23 if tag in (0,128,144,160,224) else 14)
        check(at in literals and decoded[at-3].mnemonic=="lea","enum literal load")
        text,n = literals[at]
        place = pc+at+4+word(code,at)
        equal(target.read(place,n),text.encode())
        words[tag] = text
    equal(set(words),{0,128,144,160,*range(192,225)})
    equal(len(set(words.values())),37)
    # Verify the Rust marker fixture independently of the table contents.
    # The table is indexed by discriminant, not by raw wire byte.
    rows = (HERE/"markers.tsv").read_text(encoding="utf-8").splitlines()
    equal(len(rows),256)
    seen = set()
    for b,row in enumerate(rows):
        if b<128:
            tag,value = 0,b
        elif b<160:
            tag,value = b&0xf0,b&15
        elif b<192:
            tag,value = 160,b&31
        elif b>=224:
            tag,value = 224,b-256
        else:
            tag,value = b,None
        seen.add(tag)
        label = words[tag]
        short = pretty = label
        if value is not None:
            short = f"{label}({value})"
            pretty = f"{label}(\\n    {value},\\n)"
        equal(row,f"{b}\t{short}\t{pretty}")
    equal(seen,set(words))
    print("PASS 225 switch cells, 37 variants, 188 invalid discriminants, 256 Rust marker fixtures")
    return dict(switch_low_bit_flips=flips_count,cases=256,words=words,unreachable=arms.count(1476))


def compare_all(result,objects,challenged,write):
    sys.path.insert(0,str(WORK/"RE-009-i3910-storage-reference-check"))
    import verify
    import refs
    target = refs.Target()
    direct = crosscheck(target,result,objects)
    marker = marker_cases(target,result,objects["marker"])
    previous_rows = load("previous.json")
    equal([p["start"] for p in previous_rows],[PC[k] for k in ("dirs","files","grow","drop","marker")])
    records,negative = [],{}
    placed = b""
    payload = bytearray()
    for old in previous_rows:
        pc = old["start"]
        plan = result["plans"][hex(pc)]
        key = plan["key"]
        obj = objects[key]
        raw = bytes.fromhex(obj["body"])
        n = len(raw)
        equal((pc+n,target.elf.fdes[pc]["end"],old["target"]),(old["end"],old["end"],"node115"))
        code = target.elf.body(pc,n)
        pred = bytes.fromhex(plan["placed"])
        equal(pred,code)
        equal(sha(pred),plan["sha256"])
        equal(sha(code),old["target_body_sha256"])
        before,fields = previous(old)
        equal(before,raw)
        equal(fields,[dict(offset=o,kind=k,addend=a,width=4) for o,_,k,a in obj["fields"]])
        old_packet = old["relocations"]
        old_record = json.loads(Path(old_packet["path"]).read_bytes())["records"][old_packet["pointer"][1]]
        current = compare(raw,code,fields)
        equal(current["raw_equal_bytes"],old_record["raw_equal_bytes"])
        after = compare(pred,code,[])
        check(current["relocation_qualified"] and after["raw_equal"],"comparison")
        for f in plan["fields"]:
            i = f["offset"]
            equal((word(code,i),pc+i+4+word(code,i)),(f["word"],f["to"]))
        meta,tests = metadata(target,plan,payload)
        tests.update(alternatives(plan,result,objects,code))
        if key=="drop":
            old_body,old_fields = previous(old["prior_candidate"])
            historical = compare(old_body,code,old_fields)
            equal(historical["non_relocation_difference_offsets"],[28,74])
            tests["rejected_earlier_access_list"] = historical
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
          [3370,338,3370,3028,90])
    equal([spans[k] for k in ("index","fde","lsda")],[40,380,160])
    sites = sum(len(r["sites"]) for r in records)
    equal(sites,24)
    print("PASS",totals)
    print("PASS metadata",spans,"call sites",sites,"new logical projection bytes",len(payload))
    print("PASS",tests,"corrupted direct referents",direct["wrong_referents_rejected"])
    store("placed.bin",placed,write)
    store("projection-unwind.bin",bytes(payload),write)
    store("comparison.json",dict(target_sha256=DIGEST,records=records,totals=totals,placed_sha256=sha(placed),
             metadata_sha256=sha(payload),prediction_sha256=sha((HERE/"prediction.json").read_bytes())),write)
    store("controls.json",dict(outside=challenged,subjects=negative,totals=tests,direct=direct,marker=marker),write)


if __name__=="__main__":
    write = sys.argv[1:]==["--record"]
    check(write or len(sys.argv)==1,"usage: replay.py [--record]")
    objects = load("objects.json")
    result = run(objects)
    store("prediction.json",result,False)
    print("PASS simultaneous redactions",DIGEST)
    challenged = challenge(objects,result)
    print("PASS 36 hidden endpoints, 18 changed exterior fields, three missing methods and 12 marker loads")
    compare_all(result,objects,challenged,write)

