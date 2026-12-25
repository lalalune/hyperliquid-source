"""Disjoint witness tests before reveal, field/byte challenges after reveal."""
import struct

from predict import View, check, PC, one, link, peers, readers, users, job_graph, alloc
from objects import validate


def equal(a, b):
    if a != b:
        raise ValueError((str(a)[:130], str(b)[:130]))


def reject(test, label):
    try:
        test()
    except (ValueError, AssertionError, SystemExit):
        return
    raise ValueError("undetected " + label)


def flips(source,target,bits):
    equal(source,target)
    value = bytearray(source)
    for i in range(len(value)):
        for shift in range(bits):
            value[i] ^= 1 << shift
            reject(lambda: equal(value,target),"mutation")
            value[i] ^= 1 << shift
    return len(value)*bits




def challenge(objects,result):
    v = View(0xaa,objects)
    equal(v.omit,result["omitted"])
    for sec,address,n in v.omit:
        for delta in (0,n-1):
            reject(lambda:v.at(int(address,16)+delta,1,sec),"read inside holdout")
    cand,rt = result["candidates"],result["runtime"]
    shared,graphs = result["shared"],result["jobs"]
    peer = lambda: peers(v,objects,cand,rt)
    equal(peer(),(shared,result["peers"]))
    memory = lambda: alloc(v,objects,cand,rt,graphs)
    equal(memory(),result["allocation"])
    witnesses = []
    def damage(pc,off,callback):
        i=pc+off-v.base[".text"]
        v.parts[".text"][i] ^= 1
        reject(callback,"witness at "+hex(pc+off))
        v.parts[".text"][i] ^= 1
        witnesses.append([pc,off])
    for k,tail in (("due",802),("fills",896)):
        for o in (279,355,366,550,565,tail,tail+7,tail+18,tail+91,tail+97):
            damage(result["peers"][k]["pc"],o,peer)
    damage(shared["worker"],12,peer)
    for key in ("a","b","c"):
        g = graphs[key]
        graph = lambda: job_graph(v,objects,cand,key,PC[key],shared["tls"])
        equal(graph(),g)
        for off in g["recursive_fields"]+g["drop_fields"]+[274]:
            damage(g["join"],off,graph)
        for off in (101,147):
            damage(g["job"],off,graph)
        for pc,off in (("cold",146),("cross",159),("cold_job",149),("cross_job",147),
                       ("cold_job",39),("cross_job",37)):
            damage(g[pc],off,graph)
    for p in cand["push_c"]:
        for off in (39,120,133,141):
            damage(p,off,memory)
    for off in (66,176,203,226,234,240,246):
        damage(one(cand["complete_ab"]),off,memory)
    incoming = {int(k,16):rows for k,rows in result["incoming"].items()}
    callers = lambda: users(v,objects,cand,shared,graphs,incoming)
    collectors,list_callers = callers()
    equal(list_callers,result["list_callers"])
    for k,root in collectors.items():
        for offset in (0x56,0x6c,0xb2):
            damage(root,offset+int(k=="c"),callers)
    for root,site in incoming[PC["list"]]:
        damage(root,site-root+1,callers)
    parents = v.incoming(collectors.values())
    bind = lambda: readers(v,cand,collectors,parents)
    equal(bind(),result["readers"])
    for k in ("a","b"):
        r=result["readers"][k]
        for p in r["other_readers"]:
            damage(p,0x3c,bind)
        for off in (0xaa,0xce):
            damage(r["parent"],off,bind)
        for off in (0x43,0x193):
            damage(r["fold"],off,bind)
    swapped = dict(cand,fold_a=cand["fold_b"],fold_b=cand["fold_a"])
    reject(lambda:readers(v,swapped,collectors,parents),"exchanged fold targets")
    swaps = []
    for a,b in (("fold_a","fold_b"),("join_a","join_b"),("cold_job_a","cold_job_b"),
                ("cross_a","cross_b"),("push_c","push_fills"),("node_c","node_fills"),
                ("drop_ab","drop_list")):
        bad = dict(objects)
        bad[a],bad[b] = bad[b],bad[a]
        reject(lambda:validate(bad),"swapped compiler roles")
        swaps.append([a,b])
    equal(peer(),(shared,result["peers"]))
    equal(memory(),result["allocation"])
    equal(bind(),result["readers"])
    return dict(latch_tls=int.from_bytes(v.at(graphs["a"]["cold"]+25,4),"little",signed=True),forbidden_endpoints=len(v.omit)*2,damaged_outside_fields=witnesses,
                rejected_compiler_swaps=swaps,rejected_swapped_observed_folds=True)


def alternatives(plan,result,objects,code):
    chosen = [f["to"] for f in plan["fields"]]
    role = plan["key"]
    cand = result["candidates"]
    jobs = result["jobs"]
    folds = sum([cand["fold_"+k] for k in ("a","b","c")],[])
    joins = [g["join"] for g in jobs.values()]
    if role in ("a","b"):
        replacements = {190:folds,228:[PC["list"]],551:joins,692:cand["drop_c"],
                        757:cand["cold_"+role],784:cand["cross_"+role]}
    elif role=="c":
        replacements = {175:folds,236:cand["push_c"],614:joins,917:cand["cold_c"],
                        944:cand["cross_c"],960:cand["drop_c"]+cand["drop_ab"]}
    else:
        replacements = {225:cand["drop_ab"]+cand["drop_c"]}
    wrong = {}
    for j,f in enumerate(plan["fields"]):
        step = 8 if f["kind"]==22 else 1
        alt = {chosen[j]-step,chosen[j]+step}
        alt.update(replacements.get(f["offset"],[]))
        if f["kind"]==9:
            alt.update(result["runtime"][k] for k in ("malloc","cleanup","free"))
        if f["kind"]==22:
            alt.add(result["latch_tls"])
            changed = bytearray(code)
            o = f["offset"]
            changed[o-3:o] = bytes.fromhex(objects[role]["body"])[o-3:o]
            reject(lambda:equal(changed,code),"unrelaxed TLS")
        alt.discard(chosen[j])
        for value in alt:
            changed = chosen[:]
            changed[j] = value
            reject(lambda:equal(link(plan["start"],objects[role],changed)[0],code),"wrong relocation")
        wrong[f["offset"]] = sorted(alt)
    return dict(code_bit_flips=flips(bytes.fromhex(plan["placed"]),code,8),
                rejected_field_options=wrong,wrong_fields=sum(map(len,wrong.values())))

