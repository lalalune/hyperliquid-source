"""Place hashbrown cleanup across two signal registry consumers against node 115."""
import argparse
import json
from pathlib import Path
import runpy
import struct



PACKET = Path(__file__).resolve().parent
H = runpy.run_path(str(PACKET.parent/"RE-002-node115-hashbrown-seed-link/rebuild.py"))
F,Z,S,T,digest,fields,require,read,W4,W4_RECORDS,W4_CODE = (
    H[k] for k in ("F","Z","S","T","digest","fields","require","read","W4","W4_RECORDS","W4_CODE"))
LOCK = "1bb8bb0c0f674ca880451052cbc2d9a81b643ad0f38324dca4d93e1b38b5c0a8"
MANIFEST = "89a1de2bcc776095cbff6b51b2b0b97b6f2c477f904f9d624a3861c9438a5b58"
LOCATION = "a52b3593d0e86ac5ebc26ee52173bd10d36dc13a48eb32ea4853b89b75f9242b"
W2 = PACKET.parent/"RE-002-node115-thinlto-wave2-census/w2a"


def sources(p,args):
    require(digest((W2/"Cargo.lock").read_bytes())==LOCK and digest((W2/"Cargo.toml").read_bytes())==MANIFEST,
            "locked W2a graph")
    raw = (W4/"bodies.bin").read_bytes()
    records = (W4/"census.json").read_bytes()
    prior = args.registry.read_bytes()
    require(digest(records)==W4_RECORDS and digest(raw)==W4_CODE and digest(prior)==Z["REGISTRY"],"census inputs")
    location = args.location.read_bytes()
    require(digest(location)==LOCATION,"prior iterator comparison")
    previous = {w["id"]:w for w in json.loads(location)["records"]}
    reg = {r["start"]:r for r in json.loads(prior)["windows"]}
    p.rows,wanted,originals = {},{},{}
    for w in json.loads(records)["records"]:
        v = w["start"]
        size = w["end"]-v
        if w["crate"]!="hashbrown" or size!=228:
            continue
        r = reg[v]
        body = raw[w["source_offset"]:w["source_offset"]+size]
        key = digest(body)
        require(r["id"]==f"node115-w4-thinlto-vendored-crates-{v:x}" and r["end"]==p.frames[v]==w["end"] and
                key==w["source_body_sha256"]==r["source"]["body_sha256"]!=r["target_body_sha256"]==w["target_body_sha256"],
                "original registered section")
        layout = [(x["offset"],x["kind"],x["addend"]) for x in w["relocations"]]
        require(wanted.setdefault(key,layout)==layout and all(x["width"]==4 for x in w["relocations"]),"field layout")
        p.rows[v] = dict(r,alternate_id=r["id"])
        originals[r["id"]] = dict(versions=w["candidate_versions"],symbol=w["symbol"])
    names = ("signal_hook_registry-","tokio-")
    paths = [f for f in sorted(args.deps.glob("thinlto_w2a-*.rcgu.o")) if f.name.split(".")[1].startswith(names)]
    p.symbols,_ = T["objects"](paths)
    aliases,views = {},{}
    for name,(obj,t) in sorted(p.symbols.items()):
        if t["st_info"]["type"]!="STT_FUNC":
            continue
        body = obj.get_section(t["st_shndx"]).data()
        key = digest(body)
        if key not in wanted:
            continue
        refs = fields(obj,t)
        require(t["st_size"]==len(body) and not t["st_value"] and
                [(j,k,a) for j,k,a,s in refs]==wanted[key] and all(body[j:j+4]==bytes(4) for j,k,a,s in refs),
                "compiler extent and raw fields")
        unit = obj.filename.split(".")[1].split("-")[0]
        owner,fn,opts = p.function(obj,refs[0][-1])
        require("BTreeMap" in fn.name and len(opts)==2 and fn["st_size"]==224 and
                refs[0][:3]==(93,4,-4) and refs[1][-1].name=="_rjem_sdallocx","named callee pair")
        calls = [r for r in fields(owner,fn) if "dying_next" in r[-1].name]
        require(len(calls)==2,"two tree iterator calls")
        iterators = []
        for v in sorted(opts):
            require(v not in p.rows and reg[v]["target_body_sha256"]==digest(read(p.text,v,224)) and
                    reg[v]["source"]["body_sha256"]==digest(owner.get_section(fn["st_shndx"]).data()),"registered outside body")
            inner, = {destination(p,v,f) for f in calls}
            require("dying_next" in reg[inner]["label"] and reg[inner]["end"]==p.frames[inner] and
                    digest(read(p.text,inner,p.frames[inner]-inner))==reg[inner]["target_body_sha256"],
                    "registered iterator")
            iterators.append((v,inner))
        x,y,hits = p.function(owner,calls[0][-1])
        hit, = [v for v,inner in iterators if inner in hits]
        require(digest(x.get_section(y["st_shndx"]).data())==previous[reg[dict(iterators)[hit]]["id"]]["source_sha256"],
                "compiled iterator agrees with earlier census")
        views[T["report_name"](name)] = dict(unit=unit,tree=T["report_name"](fn.name),iterator=T["report_name"](y.name),
                                               candidates=iterators,selected=hit)
        aliases.setdefault(hit,(obj,t,body,refs))
        if "raw..RawTable" in name and "4drop17h" in name:
            direct = (obj,t,body,refs)
    require(len(p.rows)==3 and len(wanted)==1 and len(views)==3 and len(aliases)==2,"three compiled views")
    key, = wanted
    return {key:direct},originals,views,sorted(aliases)


def destination(p,v,ref):
    j,k,a,s = ref
    require(v not in p.rows and v+j+4<=p.frames[v],"complete outside field")
    return v+j-a+struct.unpack("<i",read(p.text,v+j,4))[0]


def compare(args):
    p = S["Placement"](args.deps)
    compiled,originals,views,choices = sources(p,args)
    (obj,t,body,refs), = compiled.values()
    predicted,controls = {},[]
    for v,row in sorted(p.rows.items()):
        require(row["id"] in originals and originals[row["id"]]["symbol"]==t.name,"Wave 4 representative unchanged")
        near,far = sorted(choices,key=lambda q:abs(q-v))
        require(abs(near-v)<abs(far-v),"one local tree")
        links = [F["field"](refs[0],"tree drop",near,choices),
                 F["field"](refs[1],"deallocator",p.imports["_rjem_sdallocx"],"_rjem_sdallocx")]
        predicted[v] = links,[]
        controls.append((v,links[0],far))
        controls.append((v,links[1],p.imports["_rjem_malloc"]))
    require(sorted(sum(links[0]["destination"]==v for links,_ in predicted.values()) for v in choices)==[1,2],
            "one registry wrapper and two Tokio wrappers")
    rejected = []
    for v,field,dst in controls:
        j = field["offset"]
        row = p.rows[v]
        target = read(p.text,v,len(body))
        row["original_equal"] = sum(a==c for a,c in zip(body,target,strict=True))
        data = struct.pack("<i",dst+field["addend"]-v-j)
        require(data!=target[j:j+4],"incompatible helper")
        rejected.append(dict(id=row["id"],offset=j,other=dst,encoded=data.hex()))
    inputs = dict(location=LOCATION,baseline_sha256=Z["REGISTRY"],wave4=W4_RECORDS,source_archive=W4_CODE,lock=LOCK,manifest=MANIFEST,
                  representatives=originals,aliases=views,controls=rejected)
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    require(len(json.loads(result["linked-comparison.json"])["records"])==3 and
            json.loads(result["partial-comparison.json"])["all_fields"]==dict(placed=6,relocations=6,unresolved=0),
            "three complete drops")
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("location",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
