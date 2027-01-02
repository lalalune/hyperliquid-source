"""Locus compiler graph and exterior-only placement. Input VAs identify prior FDEs."""
import argparse
from collections import Counter
from pathlib import Path
import json
import struct
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items")
sys.path.insert(0, str(WORK/"RE-009-i3910-props-link"))
import image
from image import check, sha, word

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Fixed selection, no address discovery claim. The incoming Locus edge is also hidden.
CB, BR, FOLDER = 0x3ddbda0, 0x3ebe3f0, 0x457ccb0
INWORKER, JOIN = 0x3b91fe0, 0x3b8ab50
LOCAL, SHARED, WRITER = 0x41c70d0, 0x3d95590, 0x41d4490
PARENT = 0x3d2a000
SUBJECTS = {CB:"callback", BR:"bridge", FOLDER:"folder", INWORKER:"in_worker",
            JOIN:"join", LOCAL:"local", SHARED:"shared", WRITER:"writer"}
EXCLUDE = (*SUBJECTS, PARENT, 0x2957750)
OBJECT_HASH = "bf5ab2839ba1f9297012237ea1cd94c1edcfb0a61a29525acd5f5949f94ad470"


def dump(d):
    return (json.dumps(d,sort_keys=True,indent=2)+"\n").encode()


def one(it, note):
    seq = list(it)
    check(len(seq)==1, (note, len(seq), seq[:2]))
    return seq[0]


def unique(it, note):
    return one(sorted(set(it)),note)


def read_models():
    raw = (HERE/"objects.json").read_bytes()
    check(sha(raw)==OBJECT_HASH, "compiler input")
    return json.loads(raw)["profiles"]


def pick(pool, n, name=""):
    return one((o for o in pool if o["frame"]["range"]==n and
                any(name in x for x in o["symbols"])), ("compiler",n,name))


def field(o, k):
    return one((f for f in o["fields"] if f["offset"]==k), ("field", k))


def edge(src, k, dst):
    f=field(src,k)
    check(f["kind"] in (2,4) and f["addend"]==-4 and f["symbol"] in dst["symbols"],
          ("edge", k, f["symbol"],dst["symbols"]))


def graph(profiles):
    k=profiles["obj14"]
    roles={"callback":151, "bridge":575, "folder":438, "in_worker":164, "join":964,
           "outer":983, "queued":549, "cold":393, "cross":427,
           "cold_job":479, "cross_job":611, "dummy_writer":568}
    z={role:pick(k,n) for role,n in roles.items()}
    z["inline"]=pick(k,302,"run_inline")
    for name,key in (("cleanup","join"),("other_cleanup","outer")):
        z[name]=pick([o for o in k if o["object"]==z[key]["object"]],160)
    z["local"]=one((o for o in k if field(z["folder"],220)["symbol"] in o["symbols"]),"local drop")
    z["shared"]=one((o for o in k if field(z["local"],142)["symbol"] in o["symbols"]),"recursive drop")
    check(z["local"]!=z["shared"] and z["local"]["body"]==z["shared"]["body"], "distinct copies")
    z["writer"], z["error"] = [pick(profiles["shim"],n) for n in (348,209)]
    edges=[
        ("callback",132,"bridge"), ("bridge",156,"folder"), ("bridge",495,"in_worker"),
        ("in_worker",81,"join"), ("in_worker",124,"cold"), ("in_worker",160,"cross"),
        ("cold",86,"cold_job"), ("cross",116,"cross_job"),
        ("cold_job",97,"outer"), ("cross_job",94,"outer"),
        ("join",264,"queued"), ("join",496,"bridge"), ("join",731,"inline"),
        ("outer",264,"queued"), ("outer",499,"bridge"), ("outer",750,"inline"),
        ("inline",100,"bridge"), ("queued",118,"bridge"),
        ("join",946,"cleanup"), ("outer",965,"other_cleanup"),
        ("folder",220,"local"), ("writer",223,"error")]
    for role in ("local","shared"):
        edges += [(role,61,"dummy_writer"),(role,142,"shared"),(role,269,"shared")]
    for src,off,dst in edges:
        edge(z[src],off,z[dst])
    # Locus field materialization and the retained parallel specialization are separate profiles.
    cross=profiles["linked"]
    root, callback = pick(profiles["fields"],1314), pick(cross,151)
    for obj,k in ((root,1302),(pick(cross,1023),1006),(pick(cross,206),185),
                  (pick(profiles["fields"],206),185)):
        edge(obj,k,callback)
    edge(callback,132,pick(cross,575))
    edge(pick(cross,575),156,pick(cross,438))
    edge(pick(cross,575),495,pick(cross,174))
    edge(pick(cross,438),220,pick(cross,366))
    for role in ("callback","bridge","folder"):
        x=z[role]
        other=pick(cross,x["frame"]["range"])
        info=lambda o:[(r["offset"],r["kind"],r["addend"]) for r in o["fields"]]
        check(x["body"]==other["body"] and info(x)==info(other),"two profiles")
    return z, dict(edges=edges, loci=callback["symbols"], root_symbol=root["symbols"],
                   same_name=[(1314,1302),(1023,1006),(206,185)],
                   same_body=["callback","bridge","folder"],
                   selection={k:[o["object"],o["section"],o["symbols"]] for k,o in z.items()})


def relaxed(o):
    b=bytearray.fromhex(o["body"])
    for f in o["fields"]:
        i=f["offset"]
        check(b[i:i+4]==bytes(4) and ((f["kind"]==23 and f["addend"] in (0,8))
              or (f["kind"] in (2,4,9,22) and f["addend"]==-4)), "RELA")
        if f["kind"]==22:
            rex,op,m=b[i-3:i]
            check(rex in (0x48,0x4c) and op==0x8b and m&0xc7==5, "worker TLS MOV")
            b[i-3:i]=bytes([0x49 if rex==0x4c else 0x48,0xc7,0xc0|((m>>3)&7)])
    return b


def link(a,o,d):
    b=relaxed(o)
    check(set(d)=={f["offset"] for f in o["fields"]}, ("field set",hex(a)))
    for f in o["fields"]:
        i=f["offset"]
        t=d[i]
        if t is None:
            continue
        raw=t if f["kind"] in (22,23) else t+f["addend"]-(a+i)
        struct.pack_into("<i",b,i,raw)
    return bytes(b)


class View(image.Outside):
    def __init__(self,fill):
        check(image.DIGEST==NODE,"node")
        with patch.object(image,"GROUP",EXCLUDE):
            super().__init__()
        # Outside has already removed text and FDE spans before decoding any exterior sizes.
        # Exclude the exception table entirely. The forecast uses no unwind payload.
        del self.parts[".gcc_except_table"]
        del self.parts[".eh_frame_hdr"]
        for i,(lo,hi) in enumerate(self.hidden):
            sec=".text" if i%2==0 else ".eh_frame"
            first=lo-self.base[sec]
            self.parts[sec][first:first+hi-lo]=bytes([fill])*(hi-lo)
        for lo,hi in self.hidden:
            for addr in (lo,hi-1):
                try:
                    self.at(addr,1,".text" if addr>=self.base[".text"] else ".eh_frame")
                except ValueError:
                    continue
                raise ValueError(("hidden read",addr))
        self.cache={}

    def match(self,o):
        return self.matches(relaxed(o),[f["offset"] for f in o["fields"]])

    def ref(self,a,k):
        check(a in self.sizes and 0<=k<=self.sizes[a]-4,("read",hex(a),k))
        return a+k+4+word(self.at(a+k,4))

    def bindings(self,a,o):
        check(a in self.match(o), ("outside template",hex(a)))
        return {f["offset"]: word(self.at(a+f["offset"],4)) if f["kind"] in (22,23)
                else self.ref(a,f["offset"]) for f in o["fields"]}

    def refs(self,a):
        if a not in self.cache:
            out={}
            for i in self.code(a):
                if i.size==5 and i.bytes[0] in (0xe8,0xe9) or "rip" in i.op_str and i.mnemonic in (
                        "call","lea","jmp","mov"):
                    k=i.address+i.size-a-4
                    out[k]=self.ref(a,k)
            self.cache[a]=out
        return self.cache[a]

    def location(self,p):
        x,n,l,c=struct.unpack("<QQII",self.at(p,24,".data.rel.ro"))
        check(not x and 0<n<256 and p in self.dyn,("location",p))
        return (self.at(self.dyn[p],n,".rodata").decode(),l,c)


def anchor_graph(v,z,e):
    # Rebuild the graph by matching every exterior fixed-byte compiler template.
    m={role:v.match(o) for role,o in z.items() if role not in ("dummy_writer","other_cleanup")}
    e["outside_matches"]=m
    triples=[]
    for outer in m["outer"]:
        t=v.bindings(outer,z["outer"])
        queued,inline,bridge=t[264],t[750],t[499]
        check(queued in m["queued"] and inline in m["inline"] and t[965] in m["cleanup"],
              "outer job match")
        check(v.ref(queued,118)==v.ref(inline,100)==bridge, "three paths to bridge")
        info=dict(outer=outer,queued=queued,inline=inline,bridge=bridge,cleanup=t[965])
        for role,k,j in (("cold",86,97),("cross",116,94)):
            pairs=[[a,v.ref(a,k)] for a in m[role] if v.ref(a,k) in m[role+"_job"]
                   and v.ref(v.ref(a,k),j)==outer]
            info[role]=one(pairs,"same outer")
        triples.append(info)
    e["families"]=triples
    check(len(triples)==2,"two paired streams")
    peer=one((r for r in triples if r["bridge"]!=BR),"other bridge")
    here=one((r for r in triples if r["bridge"]==BR),"local bridge")
    p=one(m["join"],"other inner join")
    s=one(m["in_worker"],"other scheduler")
    x,y=v.bindings(p,z["join"]),v.bindings(s,z["in_worker"])
    check(y[81]==p and x[496]==peer["bridge"] and x[264]==peer["queued"]
          and x[731]==peer["inline"] and y[124]==peer["cold"][0] and y[160]==peer["cross"][0],
          "other worker graph")
    check(x[946] in m["cleanup"] and x[946]!=peer["cleanup"],"two linked job drops")
    e["other_family"]=dict(join=p, scheduler=s, join_bindings=x, scheduler_bindings=y)
    return m,here,peer,x,y



def peer_checks(v,z,e,m,here,peer,x,y):
    # The 59-column graph supplies an alternate callback and the two registry imports.
    upper=0x57c3b30
    refs=v.refs(upper)
    check(v.sizes[upper]==137 and set(refs)=={34,56,125}
          and refs[125]==peer["bridge"], "other callback")
    getter,reg=refs[34],refs[56]
    probe=v.at(getter,17)
    check(v.sizes[getter]==17 and probe[:12]==bytes.fromhex("64488b042500000000488d80")
          and probe[16]==0xc3 and word(probe,12)==y[15] and reg==y[33], "worker TLS")
    check(v.refs(peer["bridge"])[632]==e["other_family"]["scheduler"] and
          v.ref(peer["bridge"],324)==getter and v.ref(peer["bridge"],360)==reg,"upper path")
    check(not any(m[r] for r in ("callback","folder","bridge")),"no exterior matches")
    keys=set(m["cleanup"])|set(SUBJECTS)|{upper,peer["bridge"]}
    calls=v.incoming(keys)
    dyn={k:[p for p,t in v.dyn.items() if t==k] for k in sorted(keys)}
    check(not any(dyn.values()),"no dynamic aliases")
    check(one(calls[upper],"upper callback")[0]==0x54423c0 and
          not any(calls[t] for t in (CB, FOLDER, JOIN, INWORKER, SHARED, WRITER)), "direct uses")
    check({pc for pc,site in calls[BR]}=={here[k] for k in ("outer","queued","inline")},
          "three independent bridge uses")
    # Count the error/replacement references from ordinary unmasked child groups.
    check(len(calls[LOCAL])>100 and all(v.sizes[a]>0 for a,_ in calls[LOCAL]),"live local drop")
    # Same-width bodies in both streams are excluded as counterexamples by exterior links.
    passable=[]
    for f in m["cleanup"]:
        if not calls[f] and not dyn[f]:
            passable.append(f)
    region=lambda r,a:r["inline"]<a<r["bridge"]
    cleanup=one((f for f in passable if region(here,f)), "local unreferenced job drop")
    check(region(here,here["cleanup"]) and region(peer,peer["cleanup"]) and region(peer,x[946])
          and calls[x[946]]==[(e["other_family"]["join"],e["other_family"]["join"]+945)],
          "counterpart drop roles")
    e["incoming"]=dict(upper=upper, upper_bindings=refs, visible=calls, dynamic=dyn,
                       worker_bytes=probe.hex(), unreferenced_cleanup=passable, selected=cleanup)
    return getter,reg,cleanup


def joins(v,z,e,here,peer,x,y,reg,cleanup):
    left,right=[v.bindings(r["outer"],z["outer"]) for r in (here,peer)]
    check(len(left)==len(right)==len(x)==27,"join operand count")
    joined={}
    controls=[]
    for (i,h),(j,p) in zip(left.items(),x.items(),strict=True):
        check(right[i]==p or j in (841,946), ("independent stream",i,j))
        check(field(z["outer"],i)["kind"]==field(z["join"],j)["kind"],"join relocation kind")
        controls.append([i,j,h,right[i],p])
        joined[j]=h
    # Profile-local sleep source and worker key have a conserved adjacent pair. Three
    # disjoint 215-byte in_worker/1273-byte join/790-byte bridge families establish it.
    neighbors=[]
    for a in v.by_size[215]:
        j=v.ref(a,83)
        if v.sizes.get(j)!=1273 or v.ref(a,41)!=reg:
            continue
        b=v.ref(j,490)
        if v.sizes.get(b)!=790 or a not in v.refs(b).values():
            continue
        counter,key=v.ref(j,1108),v.ref(a,188)
        check(v.location(counter)==v.location(x[841]) and key==counter+24,
              "source/key adjacency")
        check(word(v.at(a+18,4))==y[15],"TLS neighbor")
        neighbors.append(dict(scheduler=a,join=j,bridge=b,counter=counter,key=key))
    check(len(neighbors)>=3 and y[116]==x[841]+24, "key controls")
    counter,key=[unique((r[n] for r in neighbors),n) for n in ("counter","key")]
    check(v.location(left[860])==v.location(counter) and left[860]!=counter and
          v.location(counter)[1:]==(258,9), "sleep counter aliases")
    check(v.dyn[key] in v.sizes and v.dyn[y[116]] in v.sizes,"key relocations")
    joined[841]=counter
    joined[946]=cleanup
    check(joined[496]==BR and joined[731]==here["inline"] and joined[264]==here["queued"]
          and joined[898]+8==joined[906] and joined[954]==v.plt["_Unwind_Resume"], "join links")
    check(v.imports[joined[721]]=="memcpy" and y[101]==joined[721], "memcpy")
    scheduler={15:y[15],33:reg,81:JOIN,101:y[101],116:key,124:here["cold"][0],160:here["cross"][0]}
    e["joins"]=dict(comparisons=controls,neighbors=neighbors,location=v.location(counter),
                    alternatives=[left[860],right[860],x[841]], selected_counter=counter,
                    key_target=v.dyn[key],other_key_target=v.dyn[y[116]])
    return joined,scheduler


def split_sites(v,e,getter,reg):
    # Inventory the public Rayon split diagnostics in the uninterrupted bridge neighborhood.
    # Require the same worker selector and panic ABI, retaining all other literal copies.
    lower,upper=0x3ebd000,0x3ec2000
    entries=[]
    for a in v.ordered:
        if a<lower or a>=upper or a not in v.sizes:
            continue
        calls=v.refs(a)
        if not {getter,reg}.issubset(calls.values()):
            continue
        for k,slot in calls.items():
            if k-18 not in calls or k-11 not in calls or slot not in v.got:
                continue
            msg,loc=calls[k-18],calls[k-11]
            if not v.base[".rodata"]<=msg<v.base[".rodata"]+len(v.parts[".rodata"])-8:
                continue
            if v.at(msg,9,".rodata")!=b"mid > len" or loc not in v.dyn:
                continue
            path,line,col=v.location(loc)
            entries.append(dict(owner=a,offset=k,message=msg,location=loc,panic=slot,
                                path=path,line=line,column=col))
    pairs=[]
    for suffix,l,c in (("rayon/src/slice/mod.rs",984,40),("rayon/src/vec.rs",221,35)):
        hits=[r for r in entries if r["path"].endswith(suffix) and (r["line"],r["column"])==(l,c)]
        check(len({r["owner"] for r in hits})>=3,"outside split instances")
        msg,loc,panic=[unique((r[key] for r in hits),key) for key in ("message","location","panic")]
        addresses=v.locations(hits[0]["path"].encode(),l,c)
        check(loc in addresses and len(addresses)>1 and v.dyn[panic] in v.sizes, "diagnostic aliases")
        pairs.append(dict(selected=[msg,loc,panic],locations=addresses))
    sl,ve=[r["selected"] for r in pairs]
    check(sl[0]!=ve[0] and sl[2]==ve[2],"split roles")
    e["splits"]=dict(observations=entries,choices=pairs,literal_count=len(v.literal(b"mid > len")))
    return dict(zip((528,535,546,553,560,571),sl+ve,strict=True))


def cleanup(v,z,e,m):
    # Obtain the common writer body and two alias bindings from adjacent buffered drops.
    peer=one(m["writer"],"other complete buffered writer")
    w=v.bindings(peer,z["writer"])
    anchors=[]
    for a in v.by_size[482]:
        error=v.ref(a,189)
        msg=v.ref(a,284)
        if error not in m["error"] or v.ref(a,360)!=error or v.ref(a,345)!=msg or msg not in v.dyn:
            continue
        if v.at(v.dyn[msg],33,".rodata")!=b"failed to write the buffered data":
            continue
        refs=v.refs(a)
        check([refs[k] for k in (245,332,387,399,408,422,429,440,464,472,478)]==
              [w[k] for k in (150,197,250,265,274,285,292,306,330,338,344)],"common writer roles")
        anchors.append(dict(start=a,message=msg,error=error,refs=refs))
    def adjacent(x,y):
        return y==v.ordered[v.ordered.index(x)+1]
    before=one((r for r in anchors if adjacent(r["start"],WRITER)),"writer sibling")
    after=one((r for r in anchors if adjacent(peer,r["start"])),"other writer sibling")
    check(after["error"]==w[223] and after["message"]==w[208] and
          before["error"]!=w[223] and before["message"]!=w[208],"merged writer data")
    check(adjacent(before["error"],LOCAL), "local error adjacency")
    check(v.location(before["message"])==v.location(w[208]),"equivalent WriteZero")
    check(v.dyn[w[55]] in v.sizes and v.imports[w[150]]=="memmove" and
          v.dyn[w[330]] in v.sizes and w[338]==v.plt["_Unwind_Resume"], "writer imports")
    drops=[v.bindings(a,z["local"]) for a in m["local"]]
    check(len(drops)==2 and m["local"]==m["shared"] and
          all(t[142]==t[269]==a for a,t in zip(m["local"],drops)), "exterior recursion")
    check([t[61] for t in drops].count(peer)==1 and
          all(t[306]==v.plt["_Unwind_Resume"] for t in drops), "public child edges")
    d={k:unique((t[k] for t in drops),k) for k in drops[0] if k not in (61,142,269)}
    d.update({61:WRITER,142:SHARED,269:SHARED})
    w[223],w[208]=before["error"],before["message"]
    e["cleanup"]=dict(other_writer=peer,adjacent=anchors, outside_drops=drops,
                       writer_data=[v.location(w[i]) for i in (208,250,274)],
                       bindings={k:v.dyn[w[k]] for k in (55,265,330,344)})
    return w,d


def project(fill):
    profiles=read_models()
    z,source=graph(profiles)
    v=View(fill)
    e=dict(target=NODE, object_sha256=OBJECT_HASH, graph=source, hidden=v.hidden)
    m,h,p,x,y=anchor_graph(v,z,e)
    getter,reg,job=peer_checks(v,z,e,m,h,p,x,y)
    j,s=joins(v,z,e,h,p,x,y,reg,job)
    b=split_sites(v,e,getter,reg)
    b.update({156:FOLDER,193:getter,229:reg,495:INWORKER})
    w,d=cleanup(v,z,e,m)
    plans={CB:{37:getter,59:reg,132:BR}, BR:b, FOLDER:{220:LOCAL,434:v.plt["_Unwind_Resume"]},
           INWORKER:s,JOIN:j,LOCAL:d,SHARED:d,WRITER:w}
    records,blob=[],b""
    for a,role in SUBJECTS.items():
        o=z[role]
        code=link(a,o,plans[a])
        fields=[dict(f,value=plans[a][f["offset"]]) for f in o["fields"]]
        records.append(dict(start=a,role=role,source_offset=len(blob),length=len(code),
                            sha256=sha(code),fields=fields))
        blob+=code
    e.update(records=records,placed_sha256=sha(blob))
    return {"prediction.json":dump(e),"placed.bin":blob}


def predict():
    first=project(0)
    check(project(0xcc)==first,"redaction fills disagree")
    return first


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    ap.add_argument("--export",type=Path)
    opt=ap.parse_args()
    files=predict()
    print("Two fills agree after withholding the eight subjects and two other FDEs")
    for name,data in files.items():
        if opt.export:
            (opt.export/name).write_bytes(data)
        else:
            check((HERE/name).read_bytes()==data,name)
        print(name,len(data),sha(data))

