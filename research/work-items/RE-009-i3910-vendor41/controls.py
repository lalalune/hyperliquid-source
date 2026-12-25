"""Disjoint prediction tests. Every forecast must survive a changed erase byte."""
import struct

from predict import (PC, STARTS, View, base64, capacity, btree, collectors, check, compiler_sections,
                     external, formatting, match, once, one, operand, runtime, runtime_more, sorter,
                     string_tables, tree_collect, uint, unique_got, visitor)
from frames import supplementary


def equal(a,b):
    if a!=b:
        raise ValueError((str(a)[:125],str(b)[:125]))


def reject(test,label):
    try:
        test()
    except (ValueError,AssertionError,SystemExit,KeyError):
        return
    raise ValueError("undetected "+label)


def flips(source,target,bits):
    equal(source,target)
    value=bytearray(source)
    for i in range(len(value)):
        for shift in range(bits):
            value[i]^=1<<shift
            reject(lambda:equal(value,target),"mutation")
            value[i]^=1<<shift
    return len(value)*bits


def challenge(result,frames):
    roots,obj=compiler_sections()
    v=View(0xa5,roots)
    equal([list(t) for t in v.omit],result["omit"])
    for section,a,n in v.omit:
        for o in (0,n-1):
            reject(lambda:v.at(int(a,16)+o,1,section),"redacted read")
    from predict import dump
    equal(dump(supplementary(v,obj,roots)),dump(frames))
    c={k:match(v,o) for k,o in obj.items()}
    rt=runtime(v)
    runtime_more(v,rt)
    tags=["tree_vec","tree_bulk","tree_cleanup","tree_insert","dying","sort_cleanup","median",
          "names_drop","names_fold","guard_vec","grow108"]
    targets=set(STARTS)|{x for t in tags for x in c[t]}|set(string_tables(v,c))
    targets.update(v.literal(b"Errormessage"))
    targets.update(v.literal(b"message"))
    targets.add(unique_got(v,PC["sort"]))
    targets.add(unique_got(v,result["witnesses"]["tree_collect"]["sorter"]))
    targets.update(one(q-24 for q,d in v.dyn.items() if d==PC[k]) for k in ("error_a","error_b"))
    targets.update(x for a in result["witnesses"]["visitor"]["candidates"].values() for x in a)
    inc=v.incoming(targets)
    def solve(f):
        if f is base64:
            return f(v,roots["base64"],rt,{})
        return f(v,obj,c,inc,rt,{})
    for f in (capacity,btree,sorter,tree_collect,collectors,once,uint,formatting,visitor):
        solve(f)
    damage=[]
    def test(f,p,o,kind=".text"):
        i=p+o-v.base[kind]
        v.at(p+o,1,kind)
        v.parts[kind][i]^=1
        reject(lambda:solve(f),"witness "+hex(p+o))
        v.parts[kind][i]^=1
        damage.append([f.__name__,p,o])
    w=result["witnesses"]
    for d in w["base64"]["locations"].values():
        test(base64,d,16,".data.rel.ro")
    for p in c["reserve"]:
        test(capacity,p,57)
    for o in (20,38,231):
        test(btree,w["tree_drop"]["arc"],o)
    for p in c["tree_drop"]:
        for o in (105,122,139,178):
            test(btree,p,o)
    for o in (185,229,292,326,344,403):
        test(sorter,w["sort"]["parent"],o)
    for o in (188,714,1206):
        test(sorter,w["sort"]["quick"],o)
    for p in c["tree_cleanup"]:
        test(tree_collect,p,30)
    for o in (371,1294,3486):
        test(collectors,w["collectors"]["open"],o)
    for p in w["once"]["neighbors"]:
        test(once,p,55)
    for p in c["once"]:
        test(once,p,60)
    for o in (110,155,192):
        test(uint,w["uint"]["reference"],o)
    for k in ("debug_a","debug_b","debug_c"):
        q=w["fmt"]["owners"][k]
        test(formatting,q["owner"],q["offset"]+17)
    for o in (503,766,799):
        test(visitor,w["visitor"]["reader"],o)
    seq=w["visitor"]["candidates"]["452"]
    equal(seq,w["visitor"]["candidates"]["1762"])
    normalized=[]
    for p in seq:
        check(not inc[p] and p not in v.dyn.values(),"unexpected exterior user")
        body=bytearray(v.at(p,v.sizes[p]))
        refs=external(v,p)
        for off in refs:
            body[off:off+4]=bytes(4)
        start=v.starts[p]
        fde=bytearray(v.at(start,32,".eh_frame"))
        fde[4:12]=bytes(8)
        normalized.append([body.hex(),refs,fde.hex()])
    equal(*normalized)
    return dict(redacted_endpoints=2*len(v.omit),damaged_references=damage,
                visitor_twins=seq,common_normalized=normalized[0])


def alternatives(plan,code,source,open_fields,roots,result):
    role=plan["role"]
    p=plan["start"]
    w=result["witnesses"]
    variants={}
    def alt(offset,values):
        variants.setdefault(offset,set()).update(values)
    if role=="tree_drop":
        for o in (105,178):
            alt(o,w["tree_drop"]["dying"])
    if role=="sort":
        for o in (218,317):
            alt(o,w["sort"]["wrappers"])
    if role=="strings":
        alt(202,w["collectors"]["strings"])
    if role=="pairs":
        alt(596,w["collectors"]["vectors"]+[w["collectors"]["other_vec"]])
        alt(538,[w["collectors"]["other_reserve"]])
        for o in (586,621):
            alt(o,[w["collectors"]["other_destructor"]])
    if role=="any":
        alt(1348,w["visitor"]["parsers"])
    if role=="reserve":
        alt(57,w["reserve"]["grow_template"])
    if role=="tree_collect":
        alt(404,w["tree_collect"]["drops"])
        alt(350,w["tree_collect"]["others"])
    if role=="uint":
        for rec in w["uint"]["groups"]:
            alt(rec["field"],rec["large"]+rec["short"])
    if role.startswith(("error_","debug_")):
        alt(59 if role.startswith("error_") else 84,w["fmt"]["string_tables"])
    if role=="once":
        alt(44,w["once"]["run"])
    if role=="base64":
        for off in w["base64"]["locations"]:
            alt(int(off),w["base64"]["locations"].values())
    wrong={}
    masked={o+j for o in open_fields for j in range(4)}
    # Only use observed bytes in the comparison. Every candidate comes
    # from a compiler body plus the proposed bindings.
    def project(buf):
        return bytes(b for j,b in enumerate(buf) if j not in masked)
    expected=project(code)
    for field in plan["fields"]:
        o,k,d=field["offset"],field["kind"],field["to"]
        if o in open_fields:
            continue
        options={d-1,d+1}|variants.get(o,set())
        if k==9:
            options.update(result["runtime"][name] for name in ("malloc","free","cleanup"))
        options.discard(d)
        for value in options:
            altered=bytearray(source)
            struct.pack_into("<i",altered,o,value-p-o-4)
            reject(lambda:equal(project(altered),expected),"wrong field")
        wrong[o]=sorted(options)
    return dict(code_bit_flips=flips(project(source),expected,8),rejected_field_options=wrong,
                wrong_fields=sum(map(len,wrong.values())))
