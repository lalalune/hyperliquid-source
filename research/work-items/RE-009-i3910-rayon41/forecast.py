"""Prepare all six forecasts with the complete selected sections and unwind ranges absent."""
from collections import defaultdict
import json
from pathlib import Path
import re
import struct
import sys

from compiler import P,LIB,require,verify,SIZES
from exceptions import predict_frame
import outside
from outside import TARGET,DIGEST,View,sha,one,word
from predict import runtime,match,job_graph,refs,operand,peers,PC,relaxed

# Candidate questions specified in advance. See README for how to distinguish
# the first three anchors from the conditional assignment of the orphan roles.
SCOPE={0x2957750:"join",0x29e1530:"stack",0x29e6090:"result",0x2a14830:"cold_job",
       0x2a17900:"cross_job",0x2a18510:"right"}
ADDR={name:start for start,name in SCOPE.items()}
outside.SUBJECTS=SCOPE
outside.STARTS=tuple(SCOPE)
BRIDGE=0x29f9300

# Offsets in the independently compiled sibling objects. The first two
# profiles have the same layout. The holding join is larger.
SOURCE={
    "join":("join",
        [215,498,519,643,945,957,964,975,992,1004,1010,1022,1028,1040,1046,1058,1064,1076,
         1082,1159,1169,1182,1190,1211],
        [221,534,551,712,1154,1166,1173,1184,1206,1218,1224,1236,1242,1254,1260,1272,1278,
         1290,1296,1369,1379,1392,1400,1421],
        [221,530,551,689,1282,1294,1301,1312,1334,1346,1352,1364,1370,1382,1388,1400,1406,
         1418,1424,1490,1500,1513,1521,1542]),
    "right":("job",
        [297,324,346,352,364,370,467,475,484,491,504,520,550,558],
        [303,330,352,358,370,376,481,489,498,505,518,532,566,574]),
    "cold_job":("cold_job",
        [68,366,391,398,409,418,424,528,536,545,552,565,583],
        [39,264,282,289,300,309,315,367,375,384,391,404,412]),
    "cross_job":("cross_job",
        [62,427,454,479,486,497,509,515,636,644,657,665,674,681,694,712],
        [37,329,356,375,382,393,402,408,437,445,495,503,512,519,532,540])
}


def role(s):
    s=s.removeprefix(".text.")
    # Only compare common non-private runtime symbols. Local constants
    # are validated instead from the compiler data and panic-location fields.
    if "anon." in s:
        return "private"
    if s.startswith("_ZN"):
        return re.sub(r"17h[0-9a-f]{16}E$","",s)
    if s.startswith("_R"):
        return re.sub(r"crossbeam_deque.*?6JobRefE","crossbeam_deque.JobRef.",
                      re.sub(r"Cs[0-9A-Za-z]+_","Cs_",s)).split("Cs_15rayon_user_rows")[0].split("Cs_19rayon_collect_joins")[0]
    return s


def table(o):
    return {a:(role(n),k,s) for a,n,k,s in o["fields"]}


def locations(v,pc,item):
    if "literal" in item:
        s=item["literal"].encode()
        require(v.at(pc,len(s),".rodata")==s,"wrong Rust literal")
        return
    p,length,line,col=struct.unpack("<QQII",v.at(pc,24,".data.rel.ro"))
    require((p,line,col)==(0,item["line"],item["column"]) and
            v.at(v.dyn[pc],length,".rodata").endswith(("/"+item["file"]).encode()),"wrong Rust panic site")


def sibling(v,nodes,rt):
    bank=json.loads((LIB/"objects.json").read_bytes())
    candidates={k:match(v,b) for k,b in bank.items()}
    shared,accessors=peers(v,bank,candidates,rt)
    graphs={p:job_graph(v,bank,candidates,p,PC[p],shared["tls"]) for p in ("a","b","c")}
    out={}
    for name,(family,targets,*old) in SOURCE.items():
        own=table(nodes[name])
        out[name]={}
        for p in ("a","b","c"):
            original=bank[family+"_"+p]
            link=table(original)
            pc=graphs[p][family]
            inferred=refs(v,pc,original)
            for target,base in zip(targets,old[-1 if p=="c" else 0],strict=True):
                require(own[target]==link[base],f"role {name}+{target} {own[target]} / {link[base]}")
                value=inferred[base]
                rec=out[name].setdefault(target,dict(value=value,sources=[]))
                require(rec["value"]==value,f"disagreement {name}+{target}")
                rec["sources"].append([pc,base])
                if str(target) in nodes[name]["private"]:
                    locations(v,value,nodes[name]["private"][str(target)])
                if own[target][1]==22:
                    require(value==shared["tls"],"worker/latch substitution")
        tls=[(r["value"],own[off][2]) for off,r in out[name].items() if own[off][1]==23]
        require(len(tls)==2 and len({n-a for n,a in tls})==1 and tls[0][0]!=shared["tls"],"TPOFF32 pair")
    return out,dict(graphs=graphs,shared=shared,accessors=accessors)


def placements(v,nodes):
    rt=runtime(v)
    extras,bank=sibling(v,nodes,rt)
    outsiders={k:match(v,o) for k,o in nodes.items()}
    require(not any(outsiders[k] for k in ("join","right","cold_job","cross_job")),"extra visible job")
    require(outsiders["folder"]==[0x457ccb0],"wrong secondary worker")
    require(len(outsiders["stack"])==4 and len(outsiders["result"])==2,"copy alternatives")
    targets=set(SCOPE)|set(outsiders["stack"])|set(outsiders["result"])
    inc=v.incoming(targets)
    require(all(inc[p] for p in targets-set(SCOPE)),"unaccounted exterior copy")
    anchor=nodes["bridge"]
    # Even with different serial setup, the entire split arm and its
    # relocation offsets must agree with the compiled root probe.
    require(operand(v,0x2b7f5b0,0x1230)==BRIDGE,"wrong lower launcher")
    fo=refs(v,BRIDGE,anchor)
    fixed=relaxed(anchor)
    raw=v.at(BRIDGE,v.sizes[BRIDGE])
    zeros=set()
    for offset,n,k,a in anchor["fields"]:
        zeros.update(range(offset,offset+4))
    bad=[i for i,(x,y) in enumerate(zip(raw,fixed,strict=True)) if i not in zeros and x!=y]
    require(len(bad)==61 and min(bad)==63 and max(bad)<180,"unapproved bridge variant")
    require(fo[202]==0x26e1660 and fo[239]==bank["shared"]["worker"]
            and fo[275]==fo[575]==bank["shared"]["registry"] and fo[385]==bank["shared"]["tls"],
            "launcher bridge")
    for position,item in anchor["private"].items():
        locations(v,fo[int(position)],item)
    require(inc[ADDR["join"]]==[(BRIDGE,BRIDGE+795)] and fo[796]==ADDR["join"],"join anchor")
    links={}
    for key,off,addr in (("cold",1069,87),("cross",1239,116)):
        pc=fo[off]
        to=ADDR[key+"_job"]
        require(pc in outsiders[key] and refs(v,pc,nodes[key])[addr]==to,"wrong job root")
        ip=one(i.address for i in v.code(pc) if i.mnemonic=="lea" and i.address+i.size==pc+addr+4)
        require(inc[to]==[(pc,ip)],"injection anchor")
        links[key]=dict(root=pc,job=to,field=addr)
    for p in ("stack","result","right"):
        require(not inc[ADDR[p]],"assumed orphan has visible anchor")
    slots=[a for a,sym in v.imports.items() if sym=="memcpy" and a in v.got]
    memcpy=one(slots)
    own=dict(join={268:ADDR["right"],440:BRIDGE,677:memcpy,826:BRIDGE,909:rt["free"],
                   1138:rt["free"],1146:rt["resume"],1230:ADDR["stack"],1238:rt["cleanup"],
                   1254:ADDR["result"],1262:rt["resume"],1268:rt["cleanup"]},
             right={133:BRIDGE,207:rt["free"],417:rt["free"]},
             cold_job={227:ADDR["join"],313:rt["free"],468:rt["free"]},
             cross_job={221:ADDR["join"],307:rt["free"],562:rt["free"]},
             result={74:rt["free"],125:rt["free"],133:rt["resume"]},
             stack={97:rt["free"],148:rt["free"],156:rt["resume"]})
    plans={}
    for pc,key in SCOPE.items():
        o=nodes[key]
        fields=[]
        b=relaxed(o)
        extra=extras.get(key,{})
        require(len(extra)+len(own[key])==len(o["fields"]) and not extra.keys() & own[key].keys(),"operand set")
        for off,n,k,add in o["fields"]:
            src=extra[off]["sources"] if off in extra else []
            dest=extra[off]["value"] if src else own[key][off]
            if k==9:
                require(dest in v.got and (dest==memcpy or dest in v.dyn),"GOT")
                if dest==memcpy:
                    require(n=="memcpy","import")
            if k==4:
                require(dest in v.sizes or dest in SCOPE or dest in v.plt,"call reachability")
            require((k in (2,4,9,22) and add==-4) or
                    (k==23 and "panic_count" in n and add in (0,8)),"unsupported RELA")
            value=dest if k in (22,23) else dest+add-pc-off
            struct.pack_into("<i",b,off,value)
            fields.append(dict(offset=off,kind=k,addend=add,dest=dest,value=value,witnesses=src))
        plans[key]=dict(pc=pc,bytecode=b.hex(),fields=fields,frame=predict_frame(v,rt,pc,o))
    return dict(target=DIGEST,hidden=v.omit,external_matches=outsiders,bank=bank,
                incoming={hex(k):inc[k] for k in sorted(inc)},bridge_fixed_differences=bad,
                links=links,runtime=rt,plans=plans)


def predict(nodes,fill):
    verify(nodes)
    v=View(fill,nodes)
    for a,b in v.hidden:
        for t in (a,b-1):
            name=next(s for s,pc,n in v.omit if int(pc,16)==a)
            try:
                v.at(t,1,name)
            except ValueError:
                pass
            else:
                raise ValueError("unprotected endpoint")
    return placements(v,nodes)


def main():
    require(sha(TARGET.read_bytes())==DIGEST,"node #115")
    nodes=json.loads((P/"objects.json").read_bytes())
    result=predict(nodes,0)
    print("redacted",len(result["hidden"]),"intervals")
    require(predict(nodes,0xcc)==result,"redaction-sensitive choices")
    data=json.dumps(result,indent=2,sort_keys=True)+"\n"
    if sys.argv[1:]==["--record"]:
        (P/"forecast.json").write_text(data)
    require((P/"forecast.json").read_text()==data,"forecast")
    print("fills 00 cc match, all guard boundaries rejected")
    for file in ("compiler.py","exceptions.py","forecast.py","objects.json","forecast.json"):
        print(sha((P/file).read_bytes()),file)


if __name__=="__main__":
    main()
