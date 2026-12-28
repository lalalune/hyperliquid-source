"""Time-lock projections, Storage vectors and marker formatter holdout. Input consists of compiler sections and the disjoint image view."""
from collections import Counter
import json
from pathlib import Path
import struct
import sys

from outside import DIGEST, TARGET, SUBJECTS, STARTS, WORK, View, at_target, call_sites
from outside import check, instructions, one, sha, word

PC = {key: pc for pc, key in SUBJECTS.items()}
RUNTIME = {
    "free": ("RE-002-node115-jemalloc-source-link", 84307, 165),
    "malloc": ("RE-002-node115-jemalloc-source-link", 50066, 194),
    "cleanup": ("RE-002-node115-sysroot-call-link", 3181, 20),
    "personality": ("RE-002-node115-std-vtable-link", 4788, 1439),
}


def operand(v, pc, off):
    return at_target(v.at(pc+off, 4), pc+off, 0)


def refs(v, pc, obj):
    return {o: operand(v,pc,o) for o,_,k,_ in obj["fields"]}


def direct(v, pc):
    return [operand(v, pc, i.address+i.size-4-pc) for i in v.code(pc)
            if i.size == 5 and i.bytes[0] in (232, 233) and i.mnemonic in ("jmp", "call")]


def unique_got(v, pc):
    return one(a for a, dest in v.dyn.items() if dest == pc and a in v.got)


def runtime(v):
    out = {}
    text = v.parts[".text"]
    for key, (folder, off, n) in RUNTIME.items():
        data = (WORK/folder/"linked-code.bin").read_bytes()[off:off+n]
        start = text.index(data)
        pc = start+v.base[".text"]
        check(len(data) == n and text.find(data, start+1) < 0 and v.sizes[pc] == n, "runtime shape")
        slot = one(a for a,d in v.dyn.items() if d == pc)
        check((key == "personality") == (slot not in v.got), "runtime cell")
        out[key] = slot
    out["resume"] = one(v.plt)
    return out


def match(v, obj):
    return v.matches(bytes.fromhex(obj["body"]), [o for o,*_ in obj["fields"]])


def frame(v,rt,pc,obj):
    layout = v.layout[pc]
    sites = call_sites(bytes.fromhex(obj["lsda"]), instructions(bytes.fromhex(obj["body"]), 0))
    f, cie = layout["frame"], layout["cie"]
    cf = bytearray.fromhex(obj["cie"])
    if obj["lsda"]:
        check(cf[19:23] == bytes(4), "personality")
        struct.pack_into("<i", cf, 19, rt["personality"]-cie-19)
    check(v.at(cie,len(cf),".eh_frame") == cf, "external CIE")
    ff = bytearray.fromhex(obj["fde"])
    check(ff[8:12] == bytes(4) and word(ff,12) == len(obj["body"])//2, "function extent")
    length = layout["frame_size"]
    check(len(ff)-4 <= length <= len(ff)+4 and not any(ff[length:]), "nontrivial CFI padding")
    ff = (ff+bytes(4))[:length]
    struct.pack_into("<IIi", ff,0,length-4,f+4-cie,pc-f-8)
    if obj["lsda"]:
        check(ff[16:21] == b"\x04"+bytes(4), "LSDA pointer")
        struct.pack_into("<i",ff,17,layout["lsda_options"][0]-f-17)
    base = v.base[".eh_frame_hdr"]
    return dict(**layout, search_hex=struct.pack("<ii",pc-base,f-base).hex(), fde_hex=ff.hex(),
                lsda_hex=obj["lsda"], cie_hex=cf.hex(), call_sites=sites)


def link(pc,obj,addresses):
    b = bytearray.fromhex(obj["body"])
    fields = []
    for (o,n,k,a),dest in zip(obj["fields"], addresses, strict=True):
        check(b[o:o+4] == bytes(4), "nonzero field")
        check(k in (2,4,9) and a==-4 and dest is not None,"unexpected field")
        struct.pack_into("<i",b,o,dest+a-pc-o)
        fields.append(dict(offset=o,kind=k,addend=a,name=n,to=dest,word=word(b,o)))
    return bytes(b),fields




def called_slots(v,sites):
    targets = set()
    for pc,field in sites:
        ins = one(i for i in v.code(pc) if i.address==pc+field-2)
        check(ins.bytes[:2]==b"\xff\x15" and ins.size==6 and ins.mnemonic=="call","indirect call")
        targets.add(operand(v,pc,field))
    slot = one(targets)
    check(slot in v.got,"indirect slot")
    return v.dyn[slot]


def projections(v,obj,cand,rt):
    # The independent archive, checkpoint and alerter scans bind the two
    # otherwise identical source wrappers (as in the files34 packet).
    scan = {"dirs_entry":[[0x4468e30,0x80],[0x595b520,0x35]],
            "files_entry":[[0x38c40f0,0x117],[0x595b520,0x187],[0x5a69e60,0x130]]}
    roots = {name:called_slots(v,calls) for name,calls in scan.items()}
    check(set(roots.values())==set(cand["dirs_entry"])==set(cand["files_entry"]) and
          len(cand["dirs_entry"])==2,"projected directory roles")
    pair = one(cand["pairs"])
    pairs = one(cand["pair_vec"])
    check(refs(v,pair,obj["pairs"])[40]==pairs,"pair vector")
    selected = {}
    for name,entry in roots.items():
        key = name.split("_")[0]
        fields = refs(v,entry,obj[name])
        selected[key] = fields[169]
        check(fields[71]==pair and fields[169] in cand[key+"_set"],"collector route")
    sets = {pc:refs(v,pc,obj["dirs_set"]) for pc in cand["dirs_set"]}
    check(len(sets)==4 and [sets[selected[k]][67] for k in ("dirs","files")]==[PC["dirs"],PC["files"]],
          "directory role mismatch")
    # Two outside collectors for other iterator types expose their inner
    # Vec<String> drops. All four use a different drop from the outer set.
    outer_drop = one({r[262] for r in sets.values()})
    amortize = refs(v,pairs,obj["pair_vec"])[550]
    check(outer_drop in cand["outer_drop"] and amortize in cand["amortize"],"outer cleanup and growth")
    peers = {}
    for pc,r in sets.items():
        check(r[182]==rt["free"] and r[270]==rt["resume"],"collector externals")
        inner = r[67]
        if inner not in STARTS:
            calls = direct(v,inner)
            check(amortize in calls and outer_drop not in calls,"peer reserve")
            peers[inner] = one(set(calls).intersection(cand["inner_drop"]))
    drop = one(set(peers.values()))
    check(len(peers)==2 and drop!=outer_drop,"inner cleanup role")
    drain,discard = one(cand["drain"]),one(cand["discard"])
    check(refs(v,discard,obj["discard"])=={21:drain,43:rt["free"],71:drain},"paired tree drains")
    growth = refs(v,amortize,obj["amortize"])
    check(growth[96] in cand["pairs_finish"] and growth[19]==growth[138]==rt["handle"],"pair growth")
    seen = refs(v,pairs,obj["pair_vec"])
    check(seen[236]==rt["malloc"] and seen[747]==rt["handle"] and
          seen[773]==seen[802]==rt["free"] and seen[847]==seen[882]==rt["resume"] and
          seen[853]==seen[888]==rt["cleanup"],"shared runtime")
    addresses = [rt["free"],drain,drain,drain,rt["malloc"],drain,amortize,drain,
                 rt["handle"],rt["free"],rt["free"],discard,rt["cleanup"],drop,
                 rt["resume"],discard,rt["resume"],rt["cleanup"]]
    return addresses,dict(scans=scan,entries=roots,pairs=[pair,pairs],set_builders=sets,
                          outer_drop=outer_drop,selected=selected,inner_drops=peers,amortize=amortize,
                          pair_growth=growth[96],drain=drain,discard=discard)


def growth(v,obj,cand,rt):
    # The compiler gives six 100-byte VecDeque growth routines. Validate
    # the two varying layout immediates and group the exterior instances.
    size = 100
    other = bytes.fromhex(obj["grow"]["body"])
    for align,stride,digest in obj["grow"]["layouts"]:
        body = bytearray(other)
        struct.pack_into("<i",body,40,align)
        struct.pack_into("<i",body,46,stride)
        check(sha(body)==digest,"unexplained sibling difference")
    chunks = [(0,40),(44,46),(50,54),(58,96)]
    all_visible = {}
    for pc in v.by_size[size]:
        b = v.at(pc,size)
        if all(b[a:i]==other[a:i] for a,i in chunks):
            f = refs(v,pc,obj["grow"])
            check(f[96]==rt["handle"] and f[54] in v.sizes,"external growth references")
            all_visible[pc] = [f[54],word(b,40),word(b,46)]
    # Evaluate the local bracketing rule at every possible complete
    # outside triple. The held-out location never enters this score.
    starts = sorted(all_visible)
    controls = []
    for pc in starts:
        if pc-112 in all_visible and pc+112 in all_visible:
            left,right = [all_visible[pc+i][0] for i in (-112,112)]
            controls.append([pc,left,all_visible[pc][0],right])
    check(len(controls)>100 and all(a==b==c for _,a,b,c in controls),"growth locality counterexample")
    pc = PC["grow"]
    finish = one({all_visible[pc+i][0] for i in (-112,112)})
    check(finish in cand["grow_finish"] and pc+224==finish,"sibling growth")
    aliases = set(cand["grow_finish"])
    foreign = sorted(set(r[0] for r in all_visible.values())-aliases)
    check(len(foreign)==2,"other finish specializations")
    return [finish,rt["handle"]],dict(siblings=all_visible,controls=controls,
              finish=finish,other_finish_shapes=foreign,allocator_fields=refs(v,finish,obj["grow_finish"]))


def merged(v,m):
    import itertools
    result,choices = {},{}
    for size in (4,8):
        members = [(int(k),s) for k,(s,n,*_) in m["literals"].items() if n==size]
        pools = [[a for a in v.literal(s.encode()) if a%size==0] for _,s in members]
        # lld packs same-width SHF_MERGE inputs together. Demand two
        # independent singletons per width and a unique minimum span.
        check(sum(len(g)==1 for g in pools)>=2,"unanchored constants")
        ranks = sorted((max(group)-min(group)+size,list(group)) for group in itertools.product(*pools))
        check(len(ranks)>1 and ranks[0][0]*8<ranks[1][0],"weak merge pool")
        for (off,s),address in zip(members,ranks[0][1],strict=True):
            result[off]=address
        choices[size] = dict(members=members,options=pools,ranked=ranks)
    return result,choices


def ordinary(v,m):
    # Individually byte-identical short spellings are common. Match the
    # non-merged sections together in the region after the two neighboring
    # tables. The target vendor order for FixNeg differs from this input.
    end = v.adjacent
    peers = []
    for pc in (v.marker_owner,v.ordered[v.ordered.index(v.marker_owner)+1]):
        ins = next(i for i in v.code(pc) if i.mnemonic=="lea" and "rip" in i.op_str)
        base = at_target(ins.bytes,ins.address,ins.size-4)
        check(base==end,"noncontiguous neighboring tables")
        targets = {i.address for i in v.code(pc)}
        while base+word(v.at(end,4,".rodata")) in targets:
            end += 4
        peers.append([pc,base,end])
    words = [(int(off),text.encode()) for off,(text,n,_,_) in m["literals"].items()
             if not n and text.isalnum()]
    length = sum(len(word) for _,word in words)
    b = v.at(end,length,".rodata")
    # Enumerate complete segmentations using each compiler spelling once.
    # Do not assume the declaration order or select by held-out pointers.
    def solve(buf,at,remaining):
        if not remaining:
            if not buf:
                yield {}
            return
        for item in remaining:
            off,s = item
            if buf.startswith(s):
                for tail in solve(buf[len(s):],at+len(s),[x for x in remaining if x!=item]):
                    yield {off:at,**tail}
    selected = one(solve(b,end,words))
    check(len(selected)==29,"missing unmerged sections")
    matches = {off:v.literal(word) for off,word in words}
    return selected,dict(tables=peers,ordinary_start=end,length=length,
                         physical_order=list(selected),options=matches)


def formatter(v,obj,cand):
    m = obj["marker"]
    signed = one(cand["signed"])
    unsigned = signed+len(obj["signed"]["body"])//2
    check(unsigned in cand["unsigned"] and signed==PC["marker"]+((len(m["body"])//2+15)&~15)
          and v.starts[unsigned]==v.starts[signed]+word(v.at(v.starts[signed],4,".eh_frame"))+4,
          "integer callback adjacency")
    # Identify the sole table by its three complete compiler method shapes
    # and its size/alignment words, without reading any marker operand.
    first,second = one(cand["put_str"]),one(cand["put_char"])
    table = one(a-24 for a,dest in v.dyn.items() if dest==first and v.dyn.get(a+8)==second and
                v.dyn.get(a+16) in cand["put_fmt"] and
                v.at(a-24,48,".data.rel.ro")==bytes.fromhex(m["adapter"]))
    ordinary_map,group = ordinary(v,m)
    merged_map,choices = merged(v,m)
    # Calls in the core formatter family give an independent punctuation
    # cluster. Use only sites that also build the matching adapter.
    punct = {int(k):text for k,(text,n,*_) in m["literals"].items() if not n and not text.isalnum()}
    order = sorted({(idx,s) for s,n,idx,pos in m["literals"].values() if not n and not s.isalnum()})
    check([s for idx,s in order]==[",\n","(","(\n",")"] and order[0][0]+2==order[2][0],"tuple literals")
    start = one(v.literal("".join(s for _,s in order[:3]).encode()))
    entries = {",\n":start,"(":start+2,"(\n":start+3}
    return dict(signed=signed,unsigned=unsigned,table=table,members=[v.dyn[table+i] for i in (24,32,40)],
                group=group,merged=choices,strings={**ordinary_map,**merged_map},
                punctuation=punct,entries=entries)


def marker_addresses(v,obj,evidence,users):
    table = evidence["table"]
    punct = evidence["entries"]
    joint = set.intersection(*[{pc for pc,site in users[d]} for d in [table,*punct.values()]])
    # Count the actual closing-parenthesis LEAs of the same outside callers.
    start,end = v.base[".rodata"],v.base[".rodata"]+len(v.parts[".rodata"])
    close = Counter()
    for owner in sorted(joint):
        for i in v.code(owner):
            if i.mnemonic=="lea" and "rip" in i.op_str:
                a = at_target(i.bytes,i.address,i.size-4)
                if start<=a<end and v.at(a,1,".rodata")==b")":
                    close[a]+=1
    check(len(joint)>400 and len(close)==1 and max(close.values())>400,"weak closing-parenthesis evidence")
    punct[")"]=one(close)
    evidence.update(closing_uses=close,outside_tuple_callers=sorted(joint))
    operands = {25:v.switch,192:evidence["signed"],665:evidence["unsigned"],763:evidence["unsigned"],
                1402:evidence["signed"],743:table,1382:table,**evidence["strings"]}
    for off,text in evidence["punctuation"].items():
        operands[off]=punct[text]
    arms = obj["marker"]["arms"]
    check(len(arms)==225 and len(set(arms))==38,"marker arms")
    # The source table is RELA PC32. Each stored addend already contains
    # the cell offset, which was removed in objects.py to give code offsets.
    switch = b"".join(struct.pack("<i",PC["marker"]+a-v.switch) for a in arms)
    evidence.update(switch_address=v.switch,switch_hex=switch.hex(),switch_sha256=sha(switch))
    return [operands[o] for o,*_ in obj["marker"]["fields"]]


def predict(v,obj):
    cand = {k:match(v,o) for k,o in obj.items()}
    rt = runtime(v)
    rt["handle"] = unique_got(v,one(cand["handle"]))
    paths,path_data = projections(v,obj,cand,rt)
    grow,grow_data = growth(v,obj,cand,rt)
    visual = formatter(v,obj,cand)
    grow_slot = unique_got(v,PC["grow"])
    owner_slot = unique_got(v,v.marker_owner)
    users = v.incoming({*STARTS,visual["table"],*visual["entries"].values(),grow_slot,owner_slot})
    mark = marker_addresses(v,obj,visual,users)
    calls = {key:users[pc] for pc,key in SUBJECTS.items()}
    calls["grow"] = users[grow_slot]
    calls["marker_owner"] = users[owner_slot]
    check(calls["grow"]==[(0x2698000,0x26983c8)] and sum(a==0x231eb90 for a,_ in calls["drop"])==3 and
          calls["marker"]==[(v.marker_owner,v.marker_site)],"storage edges")
    check(len(cand["drop"])==14 and all(list(refs(v,pc,obj["drop"]).values())==[rt["free"]]*2
                                    for pc in cand["drop"]),"destructor family")
    destinations = dict(dirs=paths,files=paths,drop=[rt["free"]]*2,grow=grow,marker=mark)
    plans = {}
    for pc,key in SUBJECTS.items():
        body,fields = link(pc,obj[key],destinations[key])
        plans[hex(pc)] = dict(key=key,start=pc,placed=body.hex(),fields=fields,sha256=sha(body),
                              metadata=frame(v,rt,pc,obj[key]))
    return dict(target=DIGEST,omitted=v.omit,plans=plans,runtime=rt,candidates=cand,
                routes=path_data,growth=grow_data,marker=visual,callers=calls)


def run(obj):
    check(sha(TARGET.read_bytes())==DIGEST,"target digest")
    previous = None
    for fill in (0x55,0xcc):
        v = View(fill,obj)
        current = predict(v,obj)
        check(previous is None or current==previous,"fill-dependent placement")
        previous = current
        del v
    return previous


if __name__=="__main__":
    result = run(json.loads(Path(sys.argv[1]).read_bytes()))
    print("PASS two disjoint projections",result["target"])
    for pc,p in result["plans"].items():
        print(pc,p["key"],len(p["placed"])//2,len(p["fields"]),p["sha256"])
    print("PASS switch",hex(result["marker"]["switch_address"]),result["marker"]["switch_sha256"])
    Path(sys.argv[2]).write_text(json.dumps(result,indent=2)+"\n", encoding="utf-8")

