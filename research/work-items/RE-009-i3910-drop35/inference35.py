from bisect import bisect_right
from sealed import *
from models import ARM


def links(o):
    return [dict(offset=i, width=4, kind=k, addend=v) for i, _, k, v in o["fields"]]


def pools(t, model):
    result = {}
    for name, obj in model.items():
        if name == "diagnostic":
            continue
        body = bytes.fromhex(obj["body"])
        require(all(v == -4 and k in (2, 4, 9) and body[i:i+4] == bytes(4)
                    for i, _, k, v in obj["fields"]), "object field")
        if name != "tx":
            result[name] = set(t.matches(name, body, links(obj)))
    # Keep other callee shapes observed on any complete 80-byte match too.
    shapes = {t.external(a)[i][1] for a in result["block"] for i in (44, 62)}
    result["body"] = shapes.union(*(result[k] for k in ("125", "429", "446", "451")))
    return result


def incoming(t, pool):
    s = t.section(TX)
    base = s["address"]
    text = t.data[s["offset"]:s["offset"]+s["size"]]
    owners = sorted(t.fdes)
    hits, decoded = defaultdict(list), {}
    for m in re.finditer(rb"[\xe8\xe9]", text):
        if m.end()+4 > len(text):
            continue
        pc = base+m.start()
        dst = pc+5+word(text, m.end())
        if dst not in pool:
            continue
        a = owners[bisect_right(owners, pc)-1]
        require(pc+5 <= t.fdes[a]["end"], "unmapped reference")
        if a not in decoded:
            b = t.body(a)
            insns = list(t.decoder.disasm_lite(b, a))
            require(sum(r[1] for r in insns) == len(b), "incomplete owner")
            decoded[a] = {va: arg for va, n, mn, arg in insns if n == 5 and mn in ("call", "jmp")}
        require(decoded[a].get(pc) == hex(dst), "unconfirmed direct reference")
        hits[a].append((pc, dst))
    return hits


def same(nodes):
    return only(set(nodes))


def pick_tx(graph, pools):
    qualified = {a for a, d in graph.items() if TX in d and any(d & pools[r] for r in ARM)}
    owner = only(qualified)
    return owner, {r: only(graph[owner] & pools[r]) for r in ARM}


def pick_block(graph, candidates, root):
    groups = [d & candidates for d in graph.values() if root in d]
    require(len(groups) >= 2, "at least two outside block owners")
    return same(only(g) for g in groups)


def pick_receipt(graph, calls):
    peers = {a: only(d & calls.keys()) for a, d in graph.items() if RECEIPT in d and d & calls.keys()}
    require(len(peers) >= 2 and len(set(peers.values())) >= 2, "independent receipt witnesses")
    return peers, same(calls[p] for p in peers.values())


def throws(function, *args):
    try:
        function(*args)
    except ValueError:
        return True
    raise ValueError("dissent accepted by " + function.__name__)


def switch(t, obj):
    addends = obj["pc32"]
    labels = [v-4*j for j, v in enumerate(addends)]
    starts = {i.address for i in t.disassemble(0, bytes.fromhex(obj["body"]))}
    require(len(labels) == len(set(labels)) == 4 and set(labels) <= starts and
            bytes.fromhex(obj["table"]) == bytes(16), "jump table model")
    sec = only(s for s in t.sections if s["name"] == ".rodata")
    base = sec["address"]
    b = t.read(base, sec["size"])
    def candidate(va):
        return struct.pack("<4i", *(TX+k-va for k in labels))
    p = only(base+4*j for j, (v,) in enumerate(struct.iter_unpack("<i", b))
             if v+base+4*j == TX+labels[0] and b[4*j:4*j+16] == candidate(base+4*j))
    t.proof["dispatch"] = dict(labels=labels, base=p, bytes=candidate(p).hex(), count=len(b)//4-3)
    return p


def tx(t, model, pools, graph):
    owner, used = pick_tx(graph, pools)
    groups = [a for a, d in graph.items() if all(d & pools[k] for k in ARM)]
    require(owner in groups and len(groups) == 2, "competing four-arm caller")
    rival = only(set(groups)-{owner})
    other = {k: only(graph[rival] & pools[k]) for k in ARM}
    require(all(used[k] != other[k] for k in ARM), "distinct cohort")
    split = dict(graph)
    split[rival] = split[rival] | {TX}
    throws(pick_tx, split, pools)
    throws(pick_tx, {a: d for a, d in graph.items() if a != owner}, pools)
    bound = defaultdict(set)
    for role, dest in used.items():
        bound[".text."+model[role]["symbol"]].add(dest)
        for i, sym, _, _ in model[role]["fields"]:
            bound[sym].add(t.external(dest)[i][1])
    obj = model["tx"]
    bound[".rodata."+obj["symbol"]].add(switch(t, obj))
    targets = {s: only(v) for s, v in bound.items()}
    require(set(targets)-{"_rjem_sdallocx"} == {r[1] for r in obj["fields"]}, "tx symbol set")
    diag = model["diagnostic"]
    message = only(v for k, v in targets.items() if k.startswith(".rodata..Lanon."))
    location = only(v for k, v in targets.items() if k.startswith(".data.rel.ro..Lanon."))
    n, line, col = struct.unpack("<QII", t.read(location+8, 16))
    path = t.relative[location]
    require(t.read(message, len(diag["message"])//2).hex() == diag["message"] and
            t.read(path, n) == diag["filename"].encode() and [line, col] == [diag["line"], diag["column"]],
            "Once source location and panic text")
    require(targets["_Unwind_Resume"] == witness.imports(t)["resume"], "independent PLT resolution")
    indirect = {s: p for s, p in targets.items() if s == "_rjem_sdallocx" or "panicking" in s}
    require(len(indirect) == 3 and all(t.got(t.relative[p]) == p and t.relative[p] in t.fdes
                                      for p in indirect.values()), "runtime GOT entries")
    t.proof["cohorts"] = dict(owner=owner, arms=used, rival_owner=rival, rivals=other,
                              split_rejected=True, missing_rejected=True,
                              diagnostic=[message, location, path, n, line, col],
                              runtime={s: [p, t.relative[p]] for s, p in indirect.items()})
    return targets


def block(t, model, pools, graph, targets):
    selected = pick_block(graph, pools["body"], BLOCK)
    require(selected in pools["446"], "selected shape")
    exact = model["446"]
    symbol = exact["symbol"]
    require(all(model[k]["symbol"] == symbol for k in ("429", "451")), "alternate body symbol")
    edges = t.external(selected)
    for i, s, _, _ in exact["fields"]:
        dest = edges[i][1]
        if "EthereumTxEnvelope" in s:
            require(dest == TX, "BlockBody transaction")
        elif "Header" in s:
            require(dest in pools["header"], "BlockBody header")
        else:
            require(targets[s] == dest, "BlockBody runtime")
    targets[symbol] = selected
    controls = defaultdict(list)
    for a in sorted(pools["block"]):
        actual = same(t.external(a)[i][1] for i in (44, 62))
        try:
            v = pick_block(graph, pools["body"], a)
        except ValueError:
            controls["abstain"].append([a, actual])
            continue
        require(actual == v, "block peer selection error")
        controls["agree"].append([a, actual])
    conflict = only(a for a in pools["block"] if
                    len(set().union(*(d & pools["body"] for d in graph.values() if a in d))) > 1)
    throws(pick_block, graph, pools["body"], conflict)
    t.proof["block_callers"] = dict(body=selected, destinations=[edges[i][1] for i in sorted(edges)],
                                     peers=controls, dissent_rejected=conflict)


def receipt(t, model, pools, graph, targets):
    calls = {a: t.external(a)[189][1] for a in sorted(pools["receipt"])}
    require(set(calls.values()) <= pools["log"] and len(set(calls.values())) > 1, "multiple log copies")
    peers, dest = pick_receipt(graph, calls)
    split = dict(calls)
    split[min(peers.values())] = min(set(calls.values())-{dest})
    throws(pick_receipt, graph, split)
    throws(pick_receipt, graph, {a: v for a, v in calls.items() if a != min(peers.values())})
    s = only(s for i, s, _, _ in model["receipt"]["fields"] if i == 189)
    require(model["log"]["symbol"].startswith(s+"17h"), "Log object type")
    targets[s] = dest
    for a in calls:
        for i, sym, _, _ in model["receipt"]["fields"]:
            d = t.external(a)[i][1]
            require(d == (calls[a] if i == 189 else targets[sym]), "receipt peer agreement")
    for a in pools["log"]:
        require(t.external(a)[27][1] == targets["_rjem_sdallocx"], "Log sized release")
    # Hold out all other copies in turn to test the weaker local-neighbor hypothesis.
    def bracket(a):
        left = max((p for p in calls if p < a), default=None)
        right = min((p for p in calls if p > a), default=None)
        return (calls[left] if left and right and calls[left] == calls[right] else None)
    require(bracket(RECEIPT) == dest, "bracketing receipt copies disagree")
    outcomes = [[a, bracket(a), calls[a]] for a in calls]
    require(all(not guess or guess == expected for _, guess, expected in outcomes), "bracketing error")
    t.proof["receipt_callers"] = dict(peers=peers, log=dest, outside_log_calls=calls,
                                       dissent_rejected=True, one_peer_rejected=True,
                                       bracketing_control=outcomes)


def plan(t, model):
    pools_by_name = pools(t, model)
    pool = set(SIZE).union(*(pools_by_name[k] for k in (*ARM, "body", "block", "receipt", "log")))
    refs = incoming(t, pool)
    graph = {a: {v for _, v in z} for a, z in refs.items()}
    t.proof["owners"] = {a: dict(body_sha256=sha(t.body(a)), length=len(t.body(a)), refs=refs[a])
                         for a in sorted(graph) if graph[a] & (set(SIZE) | pools_by_name["block"] |
                                                              pools_by_name["receipt"]) or
                         all(graph[a] & pools_by_name[k] for k in ARM)}
    t.proof["body_pool"] = sorted(pools_by_name["body"])
    targets = tx(t, model, pools_by_name, graph)
    block(t, model, pools_by_name, graph, targets)
    receipt(t, model, pools_by_name, graph, targets)
    return targets, pools_by_name
