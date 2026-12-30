"""RE-006 (#3915). Decodes the second field of the Ok result of the node #115
activation 0x58f1c20 (result +0x18..+0x38) on the 38 sequences of
RE-006-i3915-trigger-activation, and writes cancel_map.tsv: per Ok
activation, the ring words {cap, ptr, head, len} and the entries
(owner, Vec<u64> of order IDs). The lines the run prints must equal the
committed vectors.tsv, and the word that packet prints as the last field of
`reply activate ok` must be the ring head. Then a target mutation (the
`inc r14` that counts the pushed oid, 0x59035e9, made a nop) must change
the decoded entries. With --cargo, the Rust comparison
(src/exchange/tests/whole_call_115.rs) runs, and two edits of the Rust map
(MatchProgress::removals in perp_fill_size.rs) must each make activations
differ. Nothing is executed natively; cargo builds and tests offline.

  python3 -B research/work-items/RE-006-i3915-activation-cancel-map/verify.py           # check
  python3 -B research/work-items/RE-006-i3915-activation-cancel-map/verify.py --cargo   # + Rust tests and mutations
  python3 -B research/work-items/RE-006-i3915-activation-cancel-map/verify.py --save    # rewrite
"""
import argparse,hashlib,importlib.util,json,re,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
WI=HERE.parent
ROOT=WI.parents[1]
for d in ("RE-006-i3915-trigger-activation","RE-006-i3915-trigger-modify","RE-006-i3915-modify-whole-call"):
    sys.path.insert(0,str(WI/d))


def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path); m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m); return m


import replay_activate as ra
import activation_scenarios as scenarios
av=load("activation_verify",WI/"RE-006-i3915-trigger-activation/verify.py")
r,x,require=ra.r,ra.x,ra.require

TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TSV=HERE/"cancel_map.tsv"
RUST_COPY=ROOT/"src/exchange/tests/data/activate_cancel_map_115.tsv"
ENTRY=0x30   # ring element: owner [u8;20] at +0, Vec<u64> {cap, ptr, len} at +0x18
NOP_INC={0x59035e9:0x90,0x59035ea:0x90,0x59035eb:0x90}   # inc r14 (48 ff c6) after the oid store
MODEL=ROOT/"src/exchange/src/perp_fill_size.rs"
CARGO="cd src/exchange && CARGO_TARGET_DIR=%s cargo test --offline --test whole_call_115 %s 2>&1"
PUSH="self.removals.entry(maker.user).or_default().push(maker.oid);"
MUTATIONS=[("no oid kept in the map",PUSH,"let _ = &mut self.removals;"),
           ("oids kept newest first",PUSH,"self.removals.entry(maker.user).or_default().insert(0, maker.oid);")]


def cargo(target,filter=""):
    return subprocess.run(CARGO%(target,filter),shell=True,cwd=ROOT,capture_output=True,text=True).stdout


def rust(target):
    out=cargo(target)
    tests=dict(re.findall(r"^test (\S+) \.\.\. (\w+)$",out,re.M))
    require(tests.get("edited_activation_cancel_maps_are_detected")=="ok" and all(v=="ok" for v in tests.values()),"cargo tests %r"%tests)
    orig=MODEL.read_text(); rows={}
    try:
        for name,before,after in MUTATIONS:
            require(orig.count(before)==1,"mutation site "+name)
            MODEL.write_text(orig.replace(before,after))
            m=re.search(r"(\d+) of (\d+) operations differ",cargo(target,"rust_trigger_activation"))
            require(m is not None,"mutation not detected: "+name)
            rows[name]=m.group(0)
    finally:
        MODEL.write_text(orig)
    return dict(tests=tests,mutations=rows)


class MapWorld(ra.ActivateWorld):
    def build(self,*a,**k):
        super().build(*a,**k); self.maps=[]
    def activate(self,user,oid):
        OUT,EV=super().activate(user,oid)
        if self.q(OUT)<ra.LIMIT:
            cap,ptr,head,n=(self.q(OUT+o) for o in (0x18,0x20,0x28,0x30))
            require(n<=cap and (head<cap or cap==0),"ring words")
            if cap==0: require(ptr==8 and head==0 and n==0,"empty ring: dangling pointer 8")
            entries=[]
            for i in range(n):
                e=ptr+ENTRY*((head+i)%cap)
                vc,vp,vn=(self.q(e+o) for o in (0x18,0x20,0x28))
                require(vn<=vc,"inner Vec")
                entries.append((self.name(self.b(e,20)),[self.q(vp+8*j) for j in range(vn)]))
            owners=[o for o,_ in entries]
            require(owners==sorted(owners,key=lambda s:r.USERS[s]) and len(set(owners))==len(owners),"owners sorted, unique")
            self.maps.append((oid,cap,head,n,entries))
        return OUT,EV


def run(image,case,patches=None):
    name,users,ops=case
    w=MapWorld(image,patches); w.build([r.USERS[c] for c in users],cash=av.CASH)
    lines=[f"scenario {name} {users} {av.CASH} 0"]; rows=[]
    for i,op in enumerate(ops):
        lines.append("> "+op); k=len(w.maps)
        lines.extend(w.transact(op))
        for oid,cap,head,n,entries in w.maps[k:]:
            text=" ".join(f"{o}:{','.join(map(str,ids)) or '-'}" for o,ids in entries) or "-"
            rows.append(f"{name}\t{i}\t{oid}\t{cap}\t{head}\t{n}\t{text}")
    return lines,rows


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true"); ap.add_argument("--cargo",action="store_true")
    ap.add_argument("--target-dir",default=str(ROOT/"work/target")); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    vectors=av.VECTORS.read_text(); out=[]; rows=[]
    for case in scenarios.all_scenarios():
        lines,got=run(image,case); out+=lines; rows+=got
    require("\n".join(out)+"\n"==vectors,"same lines as the committed activation vectors")
    oks=[l for l in out if l.startswith("reply activate ok ")]
    require(len(oks)==len(rows),"one decoded ring per Ok reply")
    for l,row in zip(oks,rows):
        f=row.split("\t")
        require(l.split()[3]==f[2] and l.split()[-1]==f[4],"printed last field is the ring head: "+l)
    text="scenario\top\toid\tcap\thead\tlen\tentries\n"+"\n".join(rows)+"\n"
    # Static: the three maker outcomes of the jump table at 0x936ee0 (index byte
    # at rsp+0x200, dispatch 0x59033eb) that reach the map push at 0x5903572.
    o=image.offset(0x936ee0)
    table=[hex(0x936ee0+int.from_bytes(image.blob[o+4*i:o+4*i+4],"little",signed=True)) for i in range(4)]
    require(table==["0x59033ed","0x5903477","0x59034f0","0x59035f0"],"jump table 0x936ee0")
    code=lambda va,n:image.blob[image.offset(va):image.offset(va)+n].hex()
    require(code(0x59034e9,5)=="c644c8200a" and code(0x5903562,5)=="c644c82009","status codes 10 and 9 of cases 1 and 2")
    require(code(0x59035e5,11)=="4e893cf049ffc64d897510","push: mov [rax+r14*8], r15; inc r14; mov [r13+0x10], r14")
    # Mutation control: without the length increment the oid is not kept.
    mut=[]
    for case in scenarios.all_scenarios():
        if case[0] in ("self_trade","limit_sell_cross"): mut+=run(image,case,NOP_INC)[1]
    base=[l for l in rows if l.split("\t")[0] in ("self_trade","limit_sell_cross")]
    require(mut!=base,"nop at 0x59035e9 changes the decoded map")
    counts=dict(ok=len(rows),nonempty=sum(1 for l in rows if l.split("\t")[5]!="0"),
                heads=sorted({l.split("\t")[4] for l in rows}),oids=sum(len(e.split(":")[1].split(",")) for l in rows for e in l.split("\t")[6].split() if ":" in e))
    records=dict(target=TARGET,entry="0x58f1c20",result_words={"+0x18":"cap","+0x20":"ptr","+0x28":"head","+0x30":"len"},
                 element=dict(size=hex(ENTRY),owner="+0x0 [u8;20]",oids="+0x18 Vec<u64> {cap, ptr, len}"),
                 jump_table=dict(at="0x936ee0",dispatch="0x59033eb",targets=table),
                 push=dict(entry="0x4dcc420",value="0x4da66e0",store="0x59035e5",length="0x59035ec"),
                 copy_out=["0x58f3cfd","0x58f3d01","0x58f3d05","0x58f3d09"],
                 vectors_sha256=hashlib.sha256(vectors.encode()).hexdigest(),
                 cancel_map_sha256=hashlib.sha256(text.encode()).hexdigest(),counts=counts,
                 mutation=dict(patch="0x59035e9..0x59035eb -> nop",base=base,mutated=mut))
    old=json.loads((HERE/"records.json").read_text(), object_pairs_hook=_strict_object_pairs_215_2204) if (HERE/"records.json").exists() else {}
    if a.cargo: records["rust"]=rust(a.target_dir)
    elif "rust" in old: records["rust"]=old["rust"]
    body=json.dumps(records,indent=1,sort_keys=True)+"\n"
    print(json.dumps(counts),json.dumps(records.get("rust",{}).get("mutations",{})))
    if a.save:
        TSV.write_text(text); (HERE/"records.json").write_text(body)
    else:
        require(TSV.read_text()==text,"cancel map drift"); require((HERE/"records.json").read_text()==body,"record drift")
    if RUST_COPY.exists(): require(RUST_COPY.read_text()==text,"Rust test copy equals cancel_map.tsv")
    elif not a.save: raise AssertionError("missing "+str(RUST_COPY.relative_to(ROOT)))
    print("ok",records["cancel_map_sha256"])


if __name__=="__main__": main()
