"""Discover disjoint FDEs and RELRO tables from the redacted view, with no native edges file."""
from collections import Counter,defaultdict
import json
from hidden import P,check,load,one,sha

CARRIERS=("maps","lists","sets")
UNIVERSAL=("grow_one","u64_children","u64_visit","drop","fields 3")


def count(fam,m):
    if fam=="maps":
        return 3
    if fam=="lists":
        return m["count"]
    if fam=="sets":
        return 2


def lane(fam,m,f):
    if "leaf" in f:
        i,s,k=f["leaf"]
        if i=="u64" or (fam in CARRIERS and i==count(fam,m)-1):
            check((s,k)==(8,8),"length field")
            return "length"
        return f"leaf{i}"
    if "location" in f:
        return f"location{f['location'][1]}"
    if "of" in f:
        return f["of"]+"_"+f["role"]
    role=f.get("role","other")
    return role.replace(" ","_") if role.startswith(("u64 ","far ","near ")) else role


def catalogue(v,subjects):
    tables={}
    addresses=set(v.sizes)|set(subjects)
    for k in sorted(v.dyn):
        if v.dyn[k] not in addresses or v.dyn.get(k+8) not in v.sizes:
            continue
        try:
            d=v.descriptor(k-24)
        except (ValueError,KeyError):
            continue
        if d[0]%d[1]==0:
            tables[k-24]=d
    return tables


def digest(m):
    return sha(json.dumps(m,separators=(",",":"),sort_keys=True).encode())


def inputs(path):
    raw=path.read_bytes()
    check((P/"projection.sha256").read_text().strip()==sha(raw),"model projection")
    families=json.loads(raw)
    queries=load("queries.json")
    subject={}
    objects=load("objects.json")
    expected=load("models.json")
    used=set()
    for row in queries:
        a,fam,i=row["start"],row["family"],row["model"]
        rec=objects[fam][str(i)]
        m=rec["model"]
        check(m==families[fam][i] and digest(m)==expected[fam][str(i)],"historical template")
        used.add((fam,i))
        check(a not in subject and len(m["body"])==2*row["size"],"size")
        fs=m["fields"]
        check(all(f["kind"] in (2,4,9) and f["addend"]==-4 for f in fs),"fields")
        check([f["offset"] for f in fs if f["offset"] in row["offsets"]]==row["offsets"],"open fields")
        check(len(one(rec["sections"])["symbols"])==len(fs),"object RELAs")
        subject[a]=(fam,m,row["offsets"])
    check(len(used)==sum(map(len,objects.values()))==43 and len(subject)==58,"coverage")
    return families,subject


def discover(v,families,subjects):
    tables=catalogue(v,subjects)
    anchors=defaultdict(list)
    for addr,d in tables.items():
        anchors[d[2]].append(addr)
    check(all(anchors[a] for a in subjects),"missing independent incoming table")
    grouped=defaultdict(list)
    matches={}
    for fam,models in families.items():
        if fam=="constructors":
            continue
        for i,m in enumerate(models):
            key=m["body"],tuple(f["offset"] for f in m["fields"])
            if key not in matches:
                matches[key]=v.matches(bytes.fromhex(key[0]),key[1])
            for a in matches[key]:
                if fam!="groups" and not anchors.get(a):
                    continue
                edges=v.bindings(a,m)
                if any(addr not in tables or tables[addr][:2]!=tuple(f["leaf"][1:])
                       for f in m["fields"] if "leaf" in f for addr in [edges[f["offset"]]]):
                    continue
                grouped[a].append((fam,i,m,edges))
    peers={}
    groups={}
    conflicts={}
    for a,items in sorted(grouped.items()):
        # Keep only invariant semantic labels for measured exterior operands.
        rules={(fam,m.get("count"),m.get("payload"),
                tuple((f["offset"],f["kind"],lane(fam,m,f)) for f in m["fields"])) for fam,i,m,e in items}
        if len(rules)>1:
            conflicts[a]=[[f,i] for f,i,m,e in items]
            continue
        fam,i,m,e=items[0]
        if fam=="groups":
            groups[a]=(m["count"],m["payload"])
        else:
            peers[a]=(fam,m,e)
    check(not (set(peers)&set(subjects)) and not (set(groups)&set(subjects)),"held-out peer")
    return tables,anchors,peers,groups,conflicts
