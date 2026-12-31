"""Check #115 MessagePack unit-variant errors using paired, unlinked Rust code."""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OLD = "RE-002-i3929-harness-same-extent-wave3"
VOTES = "RE-008-alt-global-votes"
ACTIONS = "RE-010-alt-action-deserializers"
AUDIT = "RE-005-node115-reuse-callee-audit"
TYPES = {3:"GossipPriorityGasAuctionChange",4:"SetGossipPriority",20:"SetBole",134:"VoteGlobalAction"}
METHOD = {"tuple":"tuple_variant","struct":"struct_variant","newtype":"newtype_variant_seed"}
# Grouped by the source role and result layout. Each pair has different ELF operands.
GROUPS = [
    (134,"tuple", (0x18beac0,48), (0x3046af0,181)),
    (134,"struct",(0x18bec30,49), (0x3046c60,182)),
    (4,"struct",  (0x18bed20,50), (0x3047150,185)),
    (20,"struct", (0x18befa0,51), (0x3046dd0,183)),
    (3,"struct",  (0x18bf120,52), (0x3046f50,184)),
    (134,"newtype",(0x18bf500,53),(0x30477b0,187)),
    (4,"newtype", (0x18bf600,54), (0x3047eb0,189)),
    (3,"newtype", (0x18bf800,55), (0x30474b0,186)),
    (20,"newtype",(0x18bfa00,56), (0x3047b30,188)),
]
LABELS = {"tuple":b"tuple variant","struct":b"struct variant","newtype":b"newtype variant"}
FIELDS = [dict(offset=p,kind=k,addend=-4,width=4)
          for p,k in ((16,2),(28,2),(50,9),(72,2),(88,2),(98,4))]
VTABLE = struct.pack("<QQQQ",0,16,8,0)


def digest(raw):
    return sha256(raw).hexdigest()


def require(ok, what):
    if not ok:
        raise ValueError(what)


def pinned(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def compiler(base,objects):
    parser = runpy.run_path(str(base/"RE-001-node115-lock-name/rebuild.py"))
    data, symbols = {}, []
    for path in sorted(objects.glob("unit-*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF") or (b"UnitVariantAccess" not in raw and b"anon." not in raw):
            continue
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name, typ, sec, off, n = fn
            if not sec or not n:
                continue
            if typ == 1 and name.startswith("anon.") and n <= 120:
                data[name] = obj.symbol_bytes(fn),[(p-off,k,a,s[0]) for p,k,a,s in obj.rels(sec)
                                                   if off <= p < off+n]
            if typ != 2 or n != 118 or not all(s in name for s in ("rmp_serde","UnitVariantAccess")):
                continue
            if not any(s in name for s in METHOD.values()):
                continue
            body = obj.symbol_bytes(fn)
            rels = sorted(obj.rels(sec))
            require(not off and body == obj.section(sec), "complete STT_FUNC")
            require([dict(offset=p,kind=k,addend=a,width=4) for p,k,a,s in rels] == FIELDS and
                    all(body[p:p+4] == bytes(4) for p,k,a,s in rels), "compiler fields")
            symbols.append((name,body,{p:s[0] for p,k,a,s in rels}))

    choices = defaultdict(list)
    for name,body,r in symbols:
        role, = [key for key,method in METHOD.items() if method in name]
        literal = LABELS[role]
        descriptor,refs = data[r[16]]
        (p,k,a,text), = refs
        require((p,k,a)==(0,1,0) and data[text][0] == literal and
                descriptor == struct.pack("<QQ",0,len(literal)), "variant label")
        table,refs = data[r[28]]
        (p,k,a,fmt), = refs
        require((p,k,a) == (24,1,0) and table == VTABLE and "Expected3fmt" in fmt,
                "compiler Expected table")
        require("Unexpected" in r[50] and "Expected" in r[72] and "custom" in r[98],
                "compiler formatter and error roles")
        message = data[r[88]][0]
        require(b"invalid type: " in message and b", expected " in message, "message")
        tag = body[105]
        if tag in TYPES:
            require(TYPES[tag] in name, "result type")
        choices[tag,role,body,message].append(name)
    require(len(choices) == 12 and len(symbols) == 62, "source candidates")
    candidates = []
    for (tag,role,body,message),names in sorted(choices.items()):
        print(tag,role,len(names),digest(body))
        candidates.append((tag,role,body,message,len(names)))
    return candidates


def generate(base, objects, registry):
    root = base.parents[1]
    sys.path.insert(0, str(root/"tools"))
    from byte_progress import compare, load_registry
    from elf_index import sections
    from fde_extents import fde_extents

    pinned(root/"src/node-runtime/vendor/rmp-serde-1.3.0/src/decode.rs",
           "e09eff4487825feacd3668b227d62ad21bf9047de6d2522b24e404bcc2cd6e68")
    pinned(base/ACTIONS/"harness/Cargo.lock","0bf9d1397d89962cf3c2eecc9db5ca726b89fba6e11a2b86dc79dae8d20ddabc")
    pinned(base/ACTIONS/"harness/Cargo.toml","971c951cc649720452d8ac0f2f993921ab65a359b065c9f56c7833a7d7a23f9d")
    candidates = compiler(base,objects)
    image = pinned(root/"artifacts/node/115/hl-node", TARGET)

    archive = {
        VOTES: (json.loads(pinned(base/VOTES/"census.json",
                "2127b7460a2382129e2d558f7c2e2b97b1e88e16a51e177ea3237ecc088d37f4"))["windows"],
                pinned(base/VOTES/"bodies.bin",
                "4ff508bb79e6acdf523118b9e7c48ddeddeb8e43ca600ddb06287fb00458e881")),
        ACTIONS: (json.loads(pinned(base/ACTIONS/"comparison.json",
                  "fb2e9e353ca9e796c3b5c3624675a363b674c21d04794a97251f3af9d4ea8337"))["sources"],
                  pinned(base/ACTIONS/"bodies.bin",
                  "f620622f18f673e9cf08c025fb62bf49470dd084f75253116a3887ef40bfee3e")),
    }
    doc = json.loads(pinned(base/OLD/"census.json",
                    "9fd00a10d71ca2d9bfe4a0589d8fe7b19645be98e2ba803675f660a895699ae8"))
    old = pinned(base/OLD/"bodies.bin",
                 "49bde577b926c9d01e93618c215151f39ba18bcd38e27ac061eb4397ed72f2ed")
    require(doc["target_sha256"] == TARGET and doc["bodies_sha256"] == digest(old), "earlier archive")
    path = (registry or root/"research/byte-windows.json").resolve()
    live = {w["start"]:w for w in load_registry(path.parents[1], path)["windows"] if w["target"] == "node115"}
    parts = {s["name"]:s for s in sections(image)}
    frames = {f["start"]:f["end"] for f in fde_extents(image)[1] if f["section"] == ".text"}

    def read(name, v, n):
        sec = parts[name]
        i = v-sec["address"]
        require(0 <= i <= sec["size"]-n, "outside "+name)
        p = sec["offset"]+i
        return image[p:p+n]

    # All destinations below are used as observed identity checks only.
    relas = parts[".rela.dyn"]
    entries = struct.iter_unpack("<QQq",read(".rela.dyn",relas["address"],relas["size"]))
    slots = {p:a for p,k,a in entries if k == 8}
    audit = runpy.run_path(str(base/AUDIT/"audit.py"))
    audit_image = audit["Image"](image)
    direct = audit_image.operand
    audit_image.operand = lambda start,p:slots.get(direct(start,p),direct(start,p))

    def edge(v,p,t):
        require(read(".text",v+p-1,1) == b"\xe8" and direct(v,p) == t, "direct call")
        return dict(start=v,offset=p,destination=t)

    peers = {}
    def witness(v,n,packet,index,name):
        item = archive[packet][0][index]
        require(frames[v] == v+n and name in item["symbol"], "witness identity")
        off = item["source_offset"] if packet == ACTIONS else live[v]["source"]["offset"]
        src = archive[packet][1][off:off+n]
        obj = read(".text",v,n)
        result = compare(src,obj,item["relocations"])
        require(result["relocation_qualified"] and digest(obj) == live[v]["target_body_sha256"],
                "caller comparison")
        peers[v] = dict(start=v, end=v+n, target_sha256=digest(obj), source=packet, index=index,
                        offset=off, compiler_sha256=digest(src), comparison=result)
        return item

    callers = defaultdict(list)
    # Each named reference in the archived 5,016-byte caller has an observed
    # target. Require exact counts for each direct call to the four methods.
    for v,targets in [(0x2870370, [0x18beac0,0x18bec30,0x18bf600,0x18bfa00]),
                      (0x46881f0, [0x3046af0,0x3046c60,0x3047eb0,0x3047b30])]:
        item = witness(v,5016,ACTIONS,1606,"VoteGlobalAction")
        for f,r in zip(item["relocations"],item["refers"]):
            p = f["offset"]
            to = direct(v,p)
            if to in targets:
                method = ("tuple","struct","newtype","newtype")[targets.index(to)]
                require(r[0] == "symbol" and "UnitVariantAccess" in r[1] and
                        METHOD[method] in r[1], "caller symbol")
                callers[to].append(edge(v,p,to))
        require([len(callers[t]) for t in targets] == [9,25,1,1], "vote calls")
    for v,index,t in ((0x286c690,142,0x18befa0),(0x46818c0,369,0x3046dd0)):
        witness(v,831,VOTES,index,"SetBole")
        for p in (196,221,511,591,619,822):
            callers[t].append(edge(v,p,t))
    witness(0x17b3940,527,ACTIONS,81,"deserialize_enum")
    witness(0x17b8d10,779,ACTIONS,87,"deserialize_enum")
    witness(0x2885ad0,273,VOTES,150,"GossipPriorityGasAuctionChange")
    witness(0x4692ec0,273,VOTES,377,"GossipPriorityGasAuctionChange")
    witness(0x30df840,4352,VOTES,213,"SetGossipPriority")
    witness(0x19f6690,4352,ACTIONS,288,"any_inner")
    support = []
    for v,n,p,t in (
        (0x17b3940,527,349,0x18bf120),(0x2f37180,552,239,0x3046f50),
        (0x17b8d10,779,550,0x18bed20),(0x2f37dd0,806,237,0x3047150),
        (0x17b8d10,779,683,0x18bf800),(0x2f37dd0,806,456,0x30474b0),
        (0x17b9fd0,607,498,0x18bf500),(0x2f367f0,676,484,0x30477b0),
    ):
        require(frames[v] == v+n, "caller extent")
        callers[t].append(edge(v,p,t))
    for v,p,t in ((0x17b3940,216,0x2885ad0),(0x2f37180,506,0x4692ec0),
                  (0x17b8d10,168,0x19f6690),(0x2f37dd0,632,0x30df840),
                  (0x17b8d10,370,0x17b3940),(0x2f37dd0,717,0x2f37180),
                  (0x17b0ce0,368,0x18bed20)):
        support.append(edge(v,p,t))
    require(frames[0x17b0ce0] == 0x17b0ce0+549, "secondary caller")
    for v,p,t in ((0x17b9fd0,110,0x288a160),(0x2f367f0,627,0x3669b70)):
        support.append(edge(v,p,t))
        require(frames[t] == t+351 and direct(t,162) == 0x454da0 and
                read(".rodata",0x454da0,16) == b"VoteGlobalAction", "vote payload")
    support.append(edge(0x288a160,193,0x17b68a0))
    support.append(edge(0x3669b70,193,0x2f36630))

    rows, output, audits = [], bytearray(), []
    all_matches = {}
    for tag,role,left,right in GROUPS:
        source, = [b for t,q,b,_,_ in candidates if t == tag and q == role]
        if tag not in all_matches:
            all_matches[tag] = sorted(v for v,u in frames.items() if u == v+118 and
                                      compare(source,read(".text",v,118),FIELDS)["relocation_qualified"])
        # Audit only actual symbolic calls/functions, using GOT entries where present.
        # Third copies were already registered by the global vote census.
        # Its label used the first same-byte candidate. Preserve every case
        # where that name disagrees with the role named by the data.
        peer = next(t for t in all_matches[tag] if t >= 0x4800000 and
                    read(".rodata",slots[direct(t,16)],len(LABELS[role])) == LABELS[role])
        index = next(j for j,item in enumerate(archive[VOTES][0]) if item["start"] == peer)
        item = witness(peer,118,VOTES,index,TYPES[tag])
        require(digest(source) == peers[peer]["compiler_sha256"], "global vote peer code")
        label, = [m for m in METHOD.values() if m in item["symbol"]]
        peers[peer].update(archived_method=label,observed_method=METHOD[role],
                           archived_role_agrees=label==METHOD[role])
        require(read(".data.rel.ro",direct(peer,16),16)==struct.pack("<QQ",0,len(LABELS[role]))
                and slots[direct(peer,28)+24] == 0x5c4f180, "third copy data")
        for other in (right[0],peer):
            pair = [audit["site"](audit_image,other,left[0],f,symbol) for f,symbol in
                    ((FIELDS[2],"Unexpected::fmt"),(FIELDS[3],"Expected::fmt"),(FIELDS[5],"Error::custom"))]
            require(all(r["result"] not in audit["FAIL"] for r in pair), "callee identity")
            audits.append(dict(canonical=left[0],copy=other,sites=pair))
        for v,i in (left,right):
            prev = doc["records"][i]
            w = live[v]
            require(frames[v] == v+118 and w["dependency"] == "vendored-crates" and
                    all(w[k] == prev[k] for k in ("id","start","end","target","component",
                                                   "dependency","target_body_sha256")), "active FDE")
            target = read(".text", v, 118)
            require(digest(target) == prev["target_body_sha256"], "target digest")
            p = prev["source_offset"]
            rejected = old[p:p+118]
            require(digest(rejected) == prev["source_body_sha256"] and prev["relocations"] == FIELDS,
                    "old compiler body")
            earlier = compare(rejected,target,FIELDS)
            require(earlier["non_relocation_difference_offsets"] == [105] and
                    earlier["raw_equal_bytes"] == prev["raw_equal_bytes"] and not earlier["relocation_qualified"],
                    "original mismatch")
            # Score before observing the data operands. Several entries have
            # identical code but refer to different descriptions of a variant.
            trials = [compare(b,target,FIELDS) for _,_,b,_,_ in candidates]
            label,table,message = (direct(v,p) for p in (16,28,88))
            descriptor = read(".data.rel.ro",label,16)
            text = read(".rodata",slots[label],struct.unpack_from("<Q",descriptor,8)[0])
            require(read(".data.rel.ro",table,32) == VTABLE and slots[table+24] == 0x5c4f180 and
                    frames[0x5c4f180] == 0x5c4f180+23, "Expected::fmt slot")
            selected = []
            for j,(_,method,b,msg,_) in enumerate(candidates):
                observed = (descriptor == struct.pack("<QQ",0,len(LABELS[method])) and
                            text == LABELS[method] and read(".rodata",message,len(msg)) == msg)
                trials[j]["data_equal"] = observed
                if trials[j]["relocation_qualified"] and observed:
                    selected.append(j)
            chosen, = selected
            require(candidates[chosen][:3] == (tag,role,source) and v in all_matches[tag] and
                    len(callers[v]) > 0, "unique role")
            require([p for p,(a,b) in enumerate(zip(rejected,source)) if a!=b] == [105] and
                    rejected[105] == 1 and source[105] == tag, "result tag")
            result = compare(source,target,FIELDS)
            literal = sorted(set(range(118))-{j for f in FIELDS for j in range(f["offset"],f["offset"]+4)})
            for j in literal:
                bad = bytearray(source)
                bad[j] ^= 1
                require(not compare(bad,target,FIELDS)["relocation_qualified"], "compiler corruption")
            for shift in (-1,1):
                require(not compare(source,read(".text",v+shift,118),FIELDS)["relocation_qualified"], "shift")
            for j in range(len(FIELDS)):
                require(not compare(source,target,FIELDS[:j]+FIELDS[j+1:])["relocation_qualified"], "field")
            rows.append(dict(id=w["id"],start=v,end=v+118,dependency="vendored-crates",tag=tag,
                             target_body_sha256=digest(target),source_offset=len(output),
                             source_body_sha256=digest(source),relocations=FIELDS,
                             previous_index=i,previous_sha256=digest(rejected),previous_comparison=earlier,
                             trials=trials,case=METHOD[role],comparison=result,corrupted=len(literal),
                             selected=chosen,label=label,text=slots[label],table=table,format=message,
                             callers=callers[v]))
        output.extend(source)
    require(sum(p.get("archived_role_agrees") is False for p in peers.values()) == 5,
            "archived alias discrepancies")
    require(sum(x["relocation_qualified"] and not x["data_equal"] for r in rows for x in r["trials"]) == 24,
            "other same-code roles rejected")
    totals = {k:sum(r[key]["raw_equal_bytes"] for r in rows)
              for k,key in (("before","previous_comparison"),("after","comparison"))}
    totals.update(bytes=sum(r["end"]-r["start"] for r in rows),literal=sum(r["corrupted"] for r in rows),
                  raw_exact=sum(r["comparison"]["raw_equal"] for r in rows))
    result = dict(target_sha256=TARGET,source_sha256=digest(output),totals=totals,
                  witnesses=peers,support=support,callees=audits,same_extent_matches=all_matches,
                  candidates=[dict(sha256=digest(b),tag=t,role=q,symbol_count=count)
                              for t,q,b,_,count in candidates],records=rows)
    print("node #115", TARGET)
    print(len(rows),"qualified FDEs",totals,"calls",sum(map(len,callers.values())))
    return {"bodies.bin":bytes(output),"comparison.json":(json.dumps(result,separators=(",",":"), sort_keys=True)+"\n").encode()}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--objects",type=Path,required=True)
    cli.add_argument("--evidence-root",type=Path,default=HERE.parent)
    cli.add_argument("--registry",type=Path)
    cli.add_argument("--output-dir",type=Path)
    args = cli.parse_args()
    base = args.evidence_root.resolve()
    objects = args.objects
    for name,raw in generate(base,objects,args.registry).items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            (args.output_dir/name).write_bytes(raw)
        else:
            require((HERE/name).read_bytes() == raw, "replay "+name)
        print(digest(raw),name)


if __name__ == "__main__":
    main()
