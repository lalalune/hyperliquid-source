"""Predict using only unmeasured evidence, then open original and #115 records."""
import copy
import json
from pathlib import Path
import struct
import sys

from outside import logical_lsda_length
from controls import alternatives, challenge, equal, flips, reject
from predict import DIGEST, WORK, check, one, run, sha, word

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


def format_field(f):
    rel = {k:f[k] for k in ["offset","kind","addend"]}
    if f["kind"] == 23:
        rel["tls_offset"] = f["to"]
    return rel


def crosscheck(target, result, objects):
    import verify
    import refs
    rows = load("records.json")
    equal([r["start"] for r in rows], ["0x15623e0"]*2+["0x1538460","0x153dd10","0x2a02000"])
    mutated = 0
    for record in rows:
        verify.check(target, record)
        start = record["start"]
        p = result["plans"][start]
        obj = objects["paths5" if record["harness"] == "numeric37-paths-5" else p["key"]]
        code = target.elf.body(p["start"],record["bytes"])
        # records.json is a separate post-reveal direct class audit.
        # Nothing here enters a prediction, including the Command fallback.
        group = bytes.fromhex(record["body"])
        equal((record["symbol"],record["sha256"]),(obj["symbol"],sha(bytes.fromhex(obj["body"]))))
        unresolved = [{**format_field(f)} for f,r in zip(p["fields"],record["fields"],strict=True)
                      if r["class"] not in refs.SAME]
        check(compare(group,code,unresolved)["relocation_qualified"],"whole group direct verdict")
        for f in unresolved:
            equal(group[f["offset"]:f["offset"]+4],bytes(4))
        for i,(r,f) in enumerate(zip(record["fields"],p["fields"],strict=True)):
            equal((r["offset"],r["kind"],r["delta"]), (f["offset"],f["kind"],0))
            bad = copy.deepcopy(record)
            bad["fields"][i]["to"] = "0x0"
            reject(lambda: verify.check(target,bad),"incorrect referent")
            mutated += 1
    best = refs.best(rows)
    print("PASS full compiler groups",verify.summary(rows))
    print("PASS best complete groups",verify.summary(best))
    return mutated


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
        if plan["key"] == "name":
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


def compare_all(result,objects,challenge_log,write):
    sys.path.insert(0,str(WORK/"RE-009-i3910-storage-reference-check"))
    import verify
    import refs
    t = refs.Target()
    mutations = crosscheck(t,result,objects)
    priors = load("previous.json")
    equal([a["start"] for a in priors],[0x15623e0,0x2a02000,0x153dd10,0x1538460,0x1501360])
    records, negative = [], {}
    placed = b""
    payload = bytearray()
    for old in priors:
        pc = old["start"]
        plan = result["plans"][hex(pc)]
        key = plan["key"]
        obj = objects[key]
        compiler = bytes.fromhex(obj["body"])
        n = len(compiler)
        equal((pc+n,t.elf.fdes[pc]["end"],old["target"]),(old["end"],old["end"],"node115"))
        code = t.elf.body(pc,n)
        equal(sha(code),old["target_body_sha256"])
        pred = bytes.fromhex(plan["placed"])
        equal(sha(pred),plan["sha256"])
        all_fields = [format_field(f) for f in plan["fields"]]
        residual = []
        for f,rel in zip(plan["fields"],all_fields,strict=True):
            i = f["offset"]
            if f["to"] is None:
                equal((pc,i,f["word"]),(0x1538460,580,0))
                residual.append(rel)
                continue
            actual = word(code,i)
            dest = actual-f["addend"]+(pc+i if f["kind"]!=23 else 0)
            equal((actual,dest),(f["word"],f["to"]))
        first = old
        while first.get("prior_candidate"):
            first = resolve(first["prior_candidate"])
            equal((pc,old["id"],sha(code)),(first["start"],first["id"],first["target_body_sha256"]))
        original, original_fields = previous(first)
        equal(original,compiler)
        before, before_fields = previous(old)
        rebuild = bytearray(pred)
        for field in before_fields:
            i = field["offset"]
            rebuild[i:i+4] = bytes(4)
        equal(rebuild,before)
        for group in (original_fields,before_fields):
            for r in group:
                expected = one(q for q in all_fields if q["offset"]==r["offset"])
                equal({k:r[k] for k in expected},expected)
        equal(len(original_fields),len(all_fields))
        initial = compare(compiler,code,all_fields)
        current = compare(before,code,before_fields)
        after = compare(pred,code,residual)
        check(all(r["relocation_qualified"] for r in (initial,current,after)),"non-relocation differences")
        equal(after["raw_difference_offsets"],[580,581] if key=="command" else [])
        meta, checks = metadata(t,plan,payload)
        checks.update(alternatives(plan,result,compiler,pred,code,compare,all_fields,residual))
        reject(lambda: compare(pred[:-1],code,residual),"truncated body")
        for delta in (-1,1):
            check(not compare(pred,t.read(pc+delta,n),residual)["relocation_qualified"],"slid code")
        negative[hex(pc)] = checks
        now, prior = after["raw_equal_bytes"], current["raw_equal_bytes"]
        records.append(dict(id=old["id"],component=old["component"],start=pc,end=pc+n,role=key,
            source_offset=len(placed),source_length=n,source_body_sha256=sha(pred),target_body_sha256=sha(code),
            target_hex=code.hex(),raw_equal=now,old_raw_equal=prior,raw_equal_gain=now-prior,
            placed_relocations=len(all_fields)-len(residual),surviving_relocations=len(residual),
            newly_placed=len(before_fields)-len(residual),non_relocation_diffs=0,relocations=residual,
            fields=plan["fields"],sites=plan["metadata"]["call_sites"],metadata=meta,
            et_rel=initial,prior=current,after=after))
        placed += pred
        print(f"{pc:#x} {key} ET_REL {initial['raw_equal_bytes']} prior {prior} placed {now}/{n} "
              f"fields {len(all_fields)-len(residual)}/{len(all_fields)} sha256 {sha(pred)}")
    totals = {k:sum(r[k] for r in records) for k in ("source_length","raw_equal","old_raw_equal","raw_equal_gain",
                                                       "placed_relocations","surviving_relocations","newly_placed")}
    spans = {k:sum(r["metadata"].get(k,{}).get("length",0) for r in records) for k in ("index","fde","lsda")}
    tests = {k:sum(r[k] for r in negative.values()) for k in ("code_bit_flips","metadata_low_bit_flips",
                                                               "resolved_field_shifts","invalid_tls_changes")}
    equal([len(placed),len(payload),totals["raw_equal"],totals["newly_placed"],totals["placed_relocations"]],
          [2420,113,2418,42,76])
    equal([spans[k] for k in ("index","fde","lsda")],[40,344,156])
    sites = sum(len(r["sites"]) for r in records)
    equal(sites,21)
    print("PASS",totals)
    print("PASS metadata",spans,"call sites",sites,"disjoint logical generator bytes",len(payload))
    print("PASS",tests,"wrong referents",mutations)
    store("placed.bin",placed,write)
    store("generator-unwind.bin",bytes(payload),write)
    store("comparison.json",dict(target_sha256=DIGEST,records=records,totals=totals,placed_sha256=sha(placed),
          metadata_sha256=sha(payload),prediction_sha256=sha((HERE/"prediction.json").read_bytes())),write)
    store("controls.json",dict(outside=challenge_log,subjects=negative,totals=tests,
                               corrupted_referents=mutations),write)


if __name__ == "__main__":
    write = sys.argv[1:] == ["--record"]
    check(write or len(sys.argv)==1,"usage: replay.py [--record]")
    objects = load("objects.json")
    result = run(objects)
    store("prediction.json",result,False)
    print("PASS two simultaneous redactions",DIGEST)
    challenged = challenge(objects,result)
    print("PASS disjoint witness controls",challenged)
    compare_all(result,objects,challenged,write)
