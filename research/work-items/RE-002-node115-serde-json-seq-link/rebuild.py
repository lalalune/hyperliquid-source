"""Place remaining sequence and raw-value JSON calls from waves 13, 14 and 20 A."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy

PACKET = Path(__file__).resolve().parent
HELPERS = PACKET.parent/"RE-002-node115-serde-json-helper-link"
Y = runpy.run_path(str(HELPERS/"rebuild.py"))
X,S,T,digest,fields,require,read = (Y[k] for k in ("X","S","T","digest","fields","require","read"))
WAVEA = PACKET.parent/"RE-005-node115-wave20-serde-json-a-census"
BASE = "2b9b2645b6859052bb484f4dfb96f2c3a6c7ab85cdf04fe23b6c6e376cb17465"
EARLIER = {"linked":"1172e3a2f79ac303a1cc6d5c77bd87a5051799d04417584c638bb58cde78eaa0",
           "partial":"a42b7ec9e012c91665024851b83c0c8958e59a5a1e05096289b044d913afd9cc"}
INPUTS = {
    "hl_node115_rmp_json_bin":("33242a1efdbc5f1aeb6031f04ef29de7d65bde3d3a08d8165f99703d75639811",
                               "07022372d7230b3b163819fb3386bcd938472b14fb7915394865b8b848f5a987"),
    "hl_node115_ser_w14_bin":("daa6d8f1e844641c5b1c5c681524b143b868fd65dead9ee9ea9bf94a48035315",
                              "b62eb0a708af665d7f19bc552e79e8200507af32b43c03fad17f3baf22fac58b"),
    "hl_node115_w20_sja_bin":("aaebff4a36571d91375785c830b7bcd00037b7fa5657696b110949b7ed4f2ed6",
                              "0482c6670754d1b89682e7799ea31470248007445e75c71771612a73d467a740")}


def prior():
    excluded = set()
    for folder,hashes in ((HELPERS,EARLIER),(Y["SHARED"],Y["PREVIOUS"])):
        for mode,sha in hashes.items():
            blob = (folder/(mode+"-comparison.json")).read_bytes()
            require(digest(blob)==sha,"prior placements")
            doc = json.loads(blob)
            excluded.update(x["id"] for x in doc["records"])
            excluded.update(doc.get("untouched",[]))
    require(len(excluded)==1455,"prior report union")
    return excluded


def load(p,args):
    baseline = args.registry.read_bytes()
    require(digest(baseline)==BASE,"registered windows")
    reg = {w["start"]:w for w in json.loads(baseline)["windows"]}
    excluded = prior()
    p.rows,sources = {},{}
    packets = [PACKET.parent/"RE-002-node115-rmp-serde-json-monomorph-census",
               PACKET.parent/"RE-002-node115-ser-encode-wave14-census",args.wavea]
    counts = Counter()
    for (stem,(lock,census)),d,root in zip(INPUTS.items(),(args.dec,args.enc,args.seq),packets):
        is_seq = root==args.wavea
        blob = (root/("windows.json" if is_seq else "census.json")).read_bytes()
        require(digest(blob)==census and digest((root/"harness/Cargo.lock").read_bytes())==lock,
                "compiler input "+stem)
        doc = json.loads(blob)
        files = [f for f in sorted(d.glob(stem+"-*.rcgu.o")) if
                 f.name.split(".")[1].startswith(("hl_node115_","serde","alloc","core","std-","itoa","ryu"))
                 and f.read_bytes()[:4]==b"\x7fELF"]
        objects,_ = T["objects"](files)
        p.symbols.update(objects)
        normalized = {T["report_name"](name):pair for name,pair in objects.items()}
        for w in doc["records" if is_seq else "windows"]:
            if not is_seq and w["crate"]!="serde_json":
                continue
            v = w["start"]
            r = reg[v]
            key = w["source_body_sha256"]
            if r["id"] in excluded or key==r["target_body_sha256"]:
                continue
            if not is_seq and not r["label"].startswith("serde_json "):
                continue
            require(v not in p.rows and w["end"]==r["end"]==p.frames[v] and
                    key==r["source"]["body_sha256"],"existing uncovered FDE")
            name = w["symbol" if is_seq else "source_symbol"]
            obj,sym = normalized[T["report_name"](name)]
            raw = obj.get_section(sym["st_shndx"]).data()
            refs = fields(obj,sym)
            require(digest(raw)==key and len(raw)==sym["st_size"]==r["end"]-v and not sym["st_value"],
                    "complete compiler function")
            expected = [(x["offset"],x["kind" if is_seq else "type"],x["addend"],x["width"])
                        for x in w["relocations"]]
            require([(j,k,a,4) for j,k,a,s in refs]==expected and all(raw[j:j+4]==bytes(4) for j,k,a,s in refs),
                    "unplaced caller fields")
            sources.setdefault(key,(obj,sym,raw,refs))
            p.rows[v] = dict(r,alternate_id=r["id"],original_equal=w["raw_equal_bytes"])
            counts[stem] += 1
    print(dict(counts),len(sources),"templates")
    require([counts[s] for s in INPUTS]==[26,59,61],"disjoint source groups")
    p.reader_support = Y["read_support"](p,args.cache,reg)
    prior_error, = [v for v,w in reg.items() if w["label"]=="alloc::alloc::handle_alloc_error"]
    require(reg[prior_error]["source"]["body_sha256"]==digest(read(p.text,prior_error,19)),
            "placed allocation dispatch")
    p.alloc_error = prior_error
    return sources


def compare(args):
    X["reader_location"](args.cache)
    p = S["Placement"](args.dec)
    sources = load(p,args)
    predicted,old = Y["proposals"](p,sources)
    for v,(proposed,unknown) in predicted.items():
        unknown.extend((f["offset"],"stand-in call") for f in proposed if "hl_node115_" in f["name"])
        proposed[:] = [f for f in proposed if "hl_node115_" not in f["name"]]
    ids = {r["id"]:v for v,r in p.rows.items()}
    for f in old:
        f["agreed"] = read(p.text,ids[f["id"]]+f["offset"],4)==bytes.fromhex(f["predicted"])
    inputs = dict(baseline_sha256=BASE,inputs=INPUTS,prior_helpers=EARLIER,
                  prior_shared=Y["PREVIOUS"],reader_support=p.reader_support,error_anchors=p.anchors)
    return X["score"](p,sources,predicted,old,inputs)


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for item in ("registry","dec","enc","seq"):
        parser.add_argument(item,type=Path)
    parser.add_argument("--wavea",type=Path,default=WAVEA)
    parser.add_argument("--cache",type=Path,default=Path.home()/".cargo/registry/cache")
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
