"""Bind two specialized reserve helpers and write calls by paired source sections."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
Z = runpy.run_path(str(PACKET.parent/"RE-002-node115-serde-json-reader-link/rebuild.py"))
S,T,digest,fields,require,read = (Z[k] for k in ("S","T","digest","fields","require","read"))
SV = "RE-002-node115-thinlto-std-vendor-census/sv1"
W6 = "RE-002-node115-rust-vendor-wave6-census/w6_chrono_ruint_keccak_itoa"
LOCKS = {SV:"96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557",
         W6:"32337eb8173e5eed73c399f86d0a281105f1525a37d41f4bbdef714d85b723aa"}
CENSUS = {"ser-encode-wave14":"b62eb0a708af665d7f19bc552e79e8200507af32b43c03fad17f3baf22fac58b",
          "revm-alloy-wave18":"df785fc8764955987133ae83b1817838a1933d2d640e14fd69030b0a241640f7"}
SEQ = {"linked":"9b03987e4ae171067122714978f8503c2ef028c2b2c4eb52b809715e41fa8cfd",
       "partial":"72e8f67b4238c4f200070168139f1a039cb34656423fd95ccb02d7caada9c44e"}
RECENT = "83adbd1763140c6d03ccfd18f45310cb2f829e133e0da79763771dd2283a15da"
RESERVE = "7reserve21do_reserve_and_handle17h"


def inputs(p,args):
    prior = args.registry.read_bytes()
    require(digest(prior)==Z["REGISTRY"],"registry")
    p.reg = {w["start"]:w for w in json.loads(prior)["windows"]}
    p.prior = {}
    for k,h in CENSUS.items():
        blob = (PACKET.parent/f"RE-002-node115-{k}-census/census.json").read_bytes()
        require(digest(blob)==h,"census")
        for r in json.loads(blob)["windows"]:
            p.prior[r["id"]] = r
    p.excluded = {}
    blob = (PACKET.parent/"RE-002-node115-serde-json-reserve-link/linked-comparison.json").read_bytes()
    require(digest(blob)==RECENT,"prior reader overlap")
    previous = {r["id"] for r in json.loads(blob)["records"]}
    for v,w in p.reg.items():
        if w["id"].startswith("node115-ser-w14-") and w["end"]-v==108:
            if w["source"]["body_sha256"]==w["target_body_sha256"] or w["id"] in previous:
                p.excluded[v] = w["id"]
    require(len(p.excluded)==4,"two URL and two reader overlaps")
    for folder,expected in LOCKS.items():
        require(digest((PACKET.parent/folder/"Cargo.lock").read_bytes())==expected,"compiler graph")
    files = []
    for root,key in ((args.sv,"thinlto_sv1-*.clap-*.rcgu.o"),
                     (args.w6,"w6_chrono_ruint_keccak_itoa-*.serde_json-*.rcgu.o"),
                     (args.w6,"w6_chrono_ruint_keccak_itoa-*.alloc-*.rcgu.o")):
        files.extend(f for f in sorted(root.glob(key)) if f.read_bytes()[:4]==b"\x7fELF")
    p.symbols,_ = T["objects"](files)
    # The same local String method names occur in multiple objects. Select
    # the member containing both writer pairs without relying on input paths.
    matches = []
    for f in files:
        if ".clap-" not in f.name:
            continue
        local,_ = T["objects"]([f])
        if (any("3fmt5Write10write_char" in n and t["st_size"]==270 for n,(o,t) in local.items()) and
                any("impl$u20$std..io..Write" in n and "9write_all17h" in n and
                    t["st_size"]==108 for n,(o,t) in local.items())):
            matches.append(local)
    methods, = matches
    p.symbols.update(methods)
    p.order = {v:i for i,v in enumerate(sorted(p.frames))}
    p.entries = {}


def source(p,tag,member,ends="",size=None):
    (obj,t), = [(o,s) for name,(o,s) in p.symbols.items() if tag in name and name.split("17h")[0].endswith(ends)
                and member in o.filename and s["st_info"]["type"]=="STT_FUNC" and
                (size is None or s["st_size"]==size)]
    raw = obj.get_section(t["st_shndx"]).data()
    require(len(raw)==t["st_size"] and t["st_value"]==0,"function section")
    refs = fields(obj,t)
    require(all(k in (4,9) and a==-4 and raw[j:j+4]==bytes(4) for j,k,a,s in refs),"typed PC-relative fields")
    return obj,t,raw,refs


def registered(p,v,compiled,items):
    obj,t,raw,refs = compiled
    r = p.reg[v]
    w = p.prior[r["id"]]
    require(v not in p.entries and w["start"]==v and v+len(raw)==p.frames[v]==w["end"]==r["end"],
            "original complete frame")
    require(digest(raw)==w["source_body_sha256"]==r["source"]["body_sha256"]!=
            r["target_body_sha256"],"registered source")
    expected = [(f["offset"],f["type"],f["addend"],f["width"]) for f in w["relocations"]]
    require([(j,k,a,4) for j,k,a,s in refs]==expected and len(items)==len(refs),"original field list")
    p.entries[v] = compiled,items


def exact(p,v):
    row = p.reg[v]
    require(row["end"]==p.frames[v] and row["source"]["body_sha256"]==row["target_body_sha256"]==
            digest(read(p.text,v,p.frames[v]-v)),"exact outside anchor")
    return row["id"]


def field(ref,role,dst,support):
    j,k,a,s = ref
    return dict(offset=j,kind=k,addend=a,name=T["report_name"](s.name),role=role,
                destination=dst,basis="direct",support=support)


def reserve(p):
    compiled = source(p,RESERVE,".serde_json-",size=127)
    obj,t,raw,refs = compiled
    require([k for j,k,a,s in refs]==[4,9,9] and "11finish_grow" in refs[0][3].name and
            refs[1][3].name==refs[2][3].name and refs[1][3].name.endswith("raw_vec12handle_error"),
            "small reserve imports")
    grow,fn = p.resolve(obj,refs[0][3])
    require(obj==grow and fn["st_shndx"]<t["st_shndx"] and fn["st_size"]==206,"same member growth helper")
    candidates = p.function(grow,fn)[2]
    handle, = p.function(obj,refs[1][3])[2]
    slot = p.slot_for(handle)
    small = p.function(obj,t)[2]
    require(len(small)==2 and len(candidates)==4,"growth and reserve candidates")
    proof = []
    for v in small:
        pred, = [x for x in candidates if p.order[x]+1==p.order[v] and (p.frames[x]+15)&~15==v]
        anchor = exact(p,pred)
        registered(p,v,compiled,[field(refs[0],"finish_grow",pred,pred)]+
                   [field(r,"handle_error",slot,handle) for r in refs[1:]])
        proof.append(dict(caller=v,helper=pred,helper_id=anchor))
    return dict(finish_grow=candidates,handle_error=handle,got=slot,links=proof)


def sources(p):
    vec = "impl$u20$std..io..Write$u20$for$u20$alloc..vec..Vec"
    before = source(p,"3fmt5Write10write_char",".clap-",size=270)
    after = source(p,"3fmt5Write9write_str",".clap-",size=108)
    other = source(p,vec,".clap-","5write",102)
    all_bytes = source(p,vec,".clap-","9write_all",108)
    binding = source(p,RESERVE,".clap-",size=142)
    pairs = []
    for left,right,role in ((before,after,"fmt"),(other,all_bytes,"io")):
        x,t,a,first = left
        y,u,b,second = right
        require(x==y and t["st_shndx"]+2==u["st_shndx"] and
                all(x.get_section(s["st_shndx"])["sh_addralign"]==16 for s in (t,u)),"source pair")
        require(len(second)==2 and second[0][3].name=="memcpy" and second[1][3].name==binding[1].name,
                "writer imports")
        require([s.name for j,k,a,s in first if k==4]==[binding[1].name] and
                all(s.name=="memcpy" for j,k,a,s in first if k==9),"shared helper identity")
        pairs.append((left,right,role))
    require(after[2]==all_bytes[2],"same unlinked caller bytes")
    return pairs,p.function(*binding[:2])[2]

def writers(p):
    pairs,ordinary = sources(p)
    special = set(p.entries)
    memcpy = p.imports["memcpy"]
    followers = set(p.function(*pairs[0][1][:2])[2])
    require(len(followers)==45 and set(p.excluded)<=followers,"all write aliases")
    anchors = {}
    for left,right,role in pairs:
        obj,t,raw,refs = left
        for x in p.function(obj,t)[2]:
            v = (p.frames[x]+15)&~15
            if v not in followers or v in p.excluded:
                continue
            require(p.order[v]==p.order[x]+1 and x not in followers and p.frames[x]==x+len(raw),"paired FDEs")
            # Only the separate leading method is inspected. Check the named
            # reserve target and every byte of the compiler's leading function.
            outside = read(p.text,x,len(raw))
            built = bytearray(raw)
            for j,k,a,s in refs:
                if k==4:
                    target = x+j-a+struct.unpack_from("<i",outside,j)[0]
                    require(outside[j-1]==0xe8 and target in set(ordinary)|special,"qualified reserve call")
                    if target in special:
                        helper_id = p.reg[target]["id"]
                    else:
                        helper_id = exact(p,target)
                    support = x+j
                    dst = target
                else:
                    dst = memcpy
                struct.pack_into("<i",built,j,dst+a-j-x)
            require(built==outside,"all outside anchor bytes")
            if role=="io":
                exact(p,x)
            anchors[v] = dict(address=x,length=len(raw),unlinked_sha256=digest(raw),target_sha256=digest(outside),
                              symbol=T["report_name"](t.name),role=role,callee=target,helper_id=helper_id)
            registered(p,v,right,[field(right[3][0],"import",memcpy,"memcpy"),
                                  field(right[3][1],"reserve",target,support)])
    require(set(anchors)==followers-set(p.excluded) and len(anchors)==41 and
            sum(w["role"]=="io" for w in anchors.values())==1,"complete disjoint caller set")
    return anchors,ordinary


def previous(p):
    prior,misses = {},[]
    for mode,sha in SEQ.items():
        data = (PACKET.parent/f"RE-002-node115-serde-json-seq-link/{mode}-comparison.json").read_bytes()
        require(digest(data)==sha,"prior comparison")
        records = json.loads(data)
        for w in records["records"]:
            prior[w["id"]] = w
        misses.extend(records.get("rejected",[]))
    accounting = {}
    for v in p.entries:
        row = p.reg[v]
        if row["id"] not in prior:
            require(row["id"].startswith("node115-revm-w18-"),"reserve outside previous JSON census")
            continue
        w = prior[row["id"]]
        require(w["unlinked_sha256"]==row["source"]["body_sha256"] and
                w["direct_raw_equal_bytes"]<w["length"],"original writer trial or partial")
        accounting[w["id"]] = dict(direct=w["direct_raw_equal_bytes"],placed=w["after_raw_equal_bytes"])
    rejected = [w for w in misses if w["id"] in accounting]
    require(len(accounting)==41 and len(rejected)==2,"previous misses")
    return accounting,rejected


def compare(args):
    p = S["Placement"](args.sv)
    inputs(p,args)
    small = reserve(p)
    anchors,ordinary = writers(p)
    accounting,rejected = previous(p)
    # No predicted field is selected from a measured operand. Both specialized
    # reserve bodies and all 41 consumers now have immutable plans.
    code,control = bytearray(),bytearray()
    records = []
    for v,(compiled,items) in sorted(p.entries.items()):
        obj,t,raw,refs = compiled
        w = p.reg[v]
        native = read(p.text,v,len(raw))
        before = sum(a==b for a,b in zip(raw,native))
        require(before==p.prior[w["id"]]["raw_equal_bytes"],"original equality")
        linked,bad = bytearray(raw),bytearray(raw)
        for f in items:
            j = f["offset"]
            disp = f["destination"]+f["addend"]-j-v
            struct.pack_into("<i",linked,j,disp)
            struct.pack_into("<i",bad,j,disp+8)
            require(bad[j:j+4]!=native[j:j+4],"shifted field")
        require(linked==native and digest(linked)==w["target_body_sha256"],"full body "+w["id"])
        for miss in rejected:
            if miss["id"]==w["id"]:
                j = miss["offset"]
                require(native[j:j+4]!=bytes.fromhex(miss["predicted"]),"previous error")
        records.append(dict(id=w["id"],dependency=w["dependency"],offset=len(code),length=len(raw),member=obj.filename,
                            symbol=T["report_name"](t.name),linked_sha256=digest(linked),unlinked_sha256=digest(raw),
                            target_body_sha256=digest(native),sha256=digest(linked),control_sha256=digest(bad),
                            control_mismatches=sum(a!=b for a,b in zip(bad,native)),fields=items,
                            before_raw_equal_bytes=before,direct_raw_equal_bytes=len(raw),after_raw_equal_bytes=len(raw)))
        code.extend(linked)
        control.extend(bad)
    result = dict(target_sha256=S["TARGET"],baseline_sha256=Z["REGISTRY"],locks=LOCKS,censuses=CENSUS,
                  prior=SEQ,excluded_report=RECENT,excluded=p.excluded,anchors=anchors,ordinary_reserve=ordinary,
                  small_reserve=small,previous_equal=accounting,earlier_rejected=rejected,records=records)
    return {"linked-code.bin":bytes(code),"control-code.bin":bytes(control),
            "linked-comparison.json":(json.dumps(result,indent=2,sort_keys=True)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for item in ("registry","sv","w6"):
        parser.add_argument(item,type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
