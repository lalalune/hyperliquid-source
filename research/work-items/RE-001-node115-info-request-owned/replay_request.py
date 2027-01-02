"""RE-001 #3929. Link the InfoRequest clone and both JSON value serializers."""
from collections import Counter
import csv
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT/"research/work-items"
WORK = ROOT/"work/request-owned"
BASELINE = ITEMS/"RE-001-node115-evm-pool-insert"
PROFILE = ITEMS/"RE-005-info-request-value-115"/"qualified-profile.json"
prior = runpy.run_path(str(ITEMS/"RE-001-node115-evm-pool-lookup"/"verify.py"))
from replay import base, closure, compare, resolve, sha, v
from elftools.elf.elffile import ELFFile
from ownership import Image
from fde_extents import eh_frame_records
from vaults_registry_i3925 import load, upsert_windows

CLONE, SER, SNAP = 0x2ecf9d0, 0x273bf30, 0x273f3b0
HANDLER, DROP = 0x2e3ed10, 0x26b1890
SIZE = {CLONE:831, SER:11408, SNAP:682}
JUMP = {CLONE:0x640ac0, SER:0x5f45d0}
SLOTS = {0x64df710:(0x141e750,"clone5Clone5clone"), 0x64df4a0:(0x635de30,"_rjem_sdallocx"),
         0x64df4c0:(0x1680cab,"panic_in_cleanup"), 0x64e6440:(0x5c558a0,"serialize_map"),
         0x64e6448:(0x5c55a00,"SerializeStruct$GT$3end")}
FIELD = {0x26ec2b0:"literal", 0x26eb5e0:"snapshot", 0x26eb830:"text", 0x26ec100:"bool",
         0x26eba60:"address", 0x26eb010:"token", 0x26eb1d0:"settled", 0x26ebcc0:"id",
         0x26ebe80:"optional_address", 0x26eb390:"coin"}
RESUME, CLEAN = 0x63f0a50, 0x2780510
LABEL = {CLONE:"InfoRequest clone across 55 request tags",
         SER:"InfoRequest to JSON Value across 55 request tags"}
SHARD = "research/byte-windows/fp-info-api.json"


def objects(label):
    hashes, funcs, chosen = {}, {}, {}
    for path in sorted((WORK/label).glob("request.request*.o")):
        hashes[path.name] = sha(path.read_bytes())
        obj = base.Obj(path)
        for f in obj.funcs:
            name = f[0]
            funcs[name] = obj,f
            for a,part in [(CLONE,"duplicate"), (SER,"InfoRequest$GT$9serialize"),
                           (SNAP,"FileSnapshotRequest$GT$9serialize")]:
                if part in name and (a==CLONE or len(f[1])>600):
                    if not (a not in chosen):
                        raise AssertionError()
                    chosen[a] = obj,f
    if not (chosen.keys() == SIZE.keys()):
        raise AssertionError()
    return hashes,funcs,chosen


def literals(t):
    arms = json.loads(PROFILE.read_bytes())["arms"]
    lit = {0x5f65b2:"referrerStates",0x5f65c0:"l4Snapshots",0x5f65cb:"includeUsers",
           0x5f65d7:"includeTriggerOrders",0x452d40:"includeL4Details"}
    sites = {}
    if not (len(arms) == 55):
        raise AssertionError()
    for n,arm in enumerate(arms):
        if not (arm["index"]==n):
            raise AssertionError()
        first = arm["typeCall"]
        if not (first["literal"]==arm["type"] and first["key"]=="type"):
            raise AssertionError()
        lit[int(first["valueVa"],16)] = arm["type"]
        for call in [first,*arm["fields"]]:
            key = int(call["keyVa"],16)
            if not (lit.setdefault(key,call["key"])==call["key"]):
                raise AssertionError()
            site,helper = int(call["site"],16),int(call["helper"],16)
            if not (t.read(site,1)==b"\xe8" and resolve(t,site+1)==helper):
                raise AssertionError()
            if not (helper in FIELD and site not in sites):
                raise AssertionError()
            sites[site] = helper
    if not (len(sites)==108):
        raise AssertionError()
    for addr,word in lit.items():
        if not (t.read(addr,len(word))==word.encode()):
            raise AssertionError()
    return arms,lit,sites


def jump_table(t, obj, fn, a, sym, dest, arms, ops):
    j = sym["st_shndx"]
    if not (sym["st_value"]==0 and len(obj.bytes(j))==220):
        raise AssertionError()
    if not (dest==JUMP[a] and sorted(obj.relocs[j])==list(range(0,220,4))):
        raise AssertionError()
    targets = []
    for i,arm in enumerate(arms):
        off = i*4
        k,s,d = obj.relocs[j][off]
        if not (k==2 and s["st_shndx"]==fn[3] and s["st_value"]==fn[4]):
            raise AssertionError()
        pc = a+d-off
        actual = dest+struct.unpack("<i",t.read(dest+off,4))[0]
        if not (actual==pc and pc in ops):
            raise AssertionError()
        if a==SER:
            if not (pc==int(arm["destination"],16)):
                raise AssertionError()
        targets.append(hex(pc))
    if not (len(set(targets))==(55 if a==SER else 30)):
        raise AssertionError()
    return targets


def one(t,image,frames,funcs,pair,a,profile,helpers,names):
    obj,fn = pair
    arms,lit,sites = profile
    if not (t.fde[a]-a==SIZE[a]==len(fn[1]) and compare(t,a,pair)["result"]=="qualified"):
        raise AssertionError()
    raw = t.read(a,SIZE[a])
    if not ([x for x in t.bylen[len(raw)] if t.read(x,len(raw))==raw]==[a]):
        raise AssertionError()
    ops = v.instructions(raw,a)
    with open(obj.sections[fn[3]].stream.name,"rb") as f:
        cfi=prior["leaves"]["unwind"](ELFFile(f),image,frames[a],fn[0])
    if a==CLONE:
        # A longer target .eh_frame record has four extra DW_CFA_nop bytes.
        left,right = (bytes.fromhex(cfi[k]) for k in ("source_fde","target_fde"))
        if not ([int.from_bytes(b[:4],"little") for b in (left,right)]==[76,80]):
            raise AssertionError()
        if not (left[12:17]==right[12:17] and left[21:]+bytes(4)==right[21:]):
            raise AssertionError()
        if not (not cfi["fde_fixed_equal"]):
            raise AssertionError()
    else:
        if not (cfi["fde_fixed_equal"]):
            raise AssertionError()
    fields,bindings,targets,found = base.rows_for(fn),[],[],{}
    uses, strings = Counter(),Counter()
    for field,(off,k,s,d) in zip(fields,fn[2],strict=True):
        if not (field["offset"]==off and fn[1][off:off+4]==bytes(4)):
            raise AssertionError()
        b = resolve(t,a+off)
        name = s.name or obj.sections[s["st_shndx"]].name.removeprefix(".text.")
        if k==2:
            if b==JUMP.get(a):
                if not (not targets and d==-4):
                    raise AssertionError()
                targets = jump_table(t,obj,fn,a,s,b,arms,ops)
            else:
                word = lit[b].encode()
                pos = s["st_value"]+d+4
                if not (pos>=0 and obj.bytes(s["st_shndx"])[pos:pos+len(word)]==word):
                    raise AssertionError()
                strings[hex(b)] += 1
        else:
            if not (d==-4):
                raise AssertionError()
            if k==9:
                dest,role = SLOTS[b]
                if not (role in name and t.rel[b]==dest and dest in t.fde):
                    raise AssertionError()
            else:
                if not (k==4 and t.read(a+off-1,1)==b"\xe8"):
                    raise AssertionError()
                dest = b
                if b==RESUME:
                    if not (name=="_Unwind_Resume" and t.read(b,2)==b"\xff\x25"):
                        raise AssertionError()
                    if not (resolve(t,b+2)==0x64ee178):
                        raise AssertionError()
                elif b==CLEAN:
                    if not ("drop_in_place" in name and "SerializeMap" in name):
                        raise AssertionError()
                else:
                    if not (b in FIELD and "serialize_field" in name):
                        raise AssertionError()
                    if a==SER:
                        found[a+off-1] = b
                if b!=RESUME and hex(b) not in helpers:
                    child = funcs[name]
                    test = compare(t,b,child)
                    helpers[hex(b)] = dict(end=hex(t.fde[b]),role=FIELD.get(b,"cleanup"),
                                           source_sha256=sha(child[1][1]),comparison=test)
            if not (names.setdefault(hex(dest),name)==name):
                raise AssertionError()
            uses[hex(dest)] += 1
        bindings.append([off,name,hex(b)])
    if not ((a in JUMP)==bool(targets)):
        raise AssertionError()
    if a==CLONE:
        if not (uses=={"0x141e750":14,"0x635de30":1,hex(RESUME):1}):
            raise AssertionError()
    if a==SER:
        if not (found==sites and sum(strings.values())==163):
            raise AssertionError()
        if not (uses[hex(CLEAN)]==56 and uses["0x5c558a0"]==55 and uses["0x5c55a00"]==1):
            raise AssertionError()
    accept=prior["leaves"]["accepted"]
    if not (accept(a,fn[1],raw,bindings)):
        raise AssertionError()
    if not (not accept(a,fn[1],raw[:-1],bindings) and not accept(a,fn[1],t.read(a+1,len(raw)),bindings)):
        raise AssertionError()
    # Reject every relocated operand shifted by a bit and every fixed instruction start.
    positions = {pc-a for pc in ops} | {off+i for off,_,_ in bindings for i in range(4)}
    for i in positions:
        bad=bytearray(raw)
        bad[i]^=1
        if not (not accept(a,fn[1],bad,bindings)):
            raise AssertionError()
    stats = base.byte_progress.compare(fn[1],raw,fields)
    print(hex(a),stats["raw_equal_bytes"],"raw",stats["non_relocation_bytes"],"fixed",len(raw),len(fields))
    return dict(start=a,end=t.fde[a],target=raw.hex(),target_sha256=sha(raw),
                symbol=fn[0],source_body_sha256=sha(fn[1]),bindings=bindings,relocations=fields,
                uses=uses,strings=strings,targets=targets,unwind=cfi,rejected_flips=len(positions),**stats)


def guards(t,arms):
    ops = v.instructions(t.read(SER,SIZE[SER]),SER)
    out = {}
    for i,test in [(4,0x273cce3),(48,0x273ca3e),(49,0x273cc10)]:
        arm = arms[i]
        start = int(arm["destination"],16)
        field = arm["fields"][-1]
        if not (field["key"]==("includeDebugDetails" if i==4 else "only_use_db")):
            raise AssertionError()
        site = int(field["site"],16)
        if not (start<test<site<0x273e808):
            raise AssertionError()
        if not (ops[start].mnemonic=="movzx" and ops[start].op_str==(
            "ebp, byte ptr [r14 + 8]" if i==4 else "ebp, byte ptr [r14 + 0x10]")):
            raise AssertionError()
        if not (ops[start+5].op_str=="bpl, 1" and ops[start+5].mnemonic=="cmp"):
            raise AssertionError()
        if not (ops[start+9].op_str==("edx, 2" if i==4 else "edx, 3")):
            raise AssertionError()
        if not (ops[start+14].mnemonic=="sbb" and ops[start+14].op_str=="rdx, 0"):
            raise AssertionError()
        if not (ops[test].mnemonic=="test" and ops[test].op_str=="bpl, bpl"):
            raise AssertionError()
        if not (ops[test+3].mnemonic=="je" and ops[test+3].op_str=="0x273e808"):
            raise AssertionError()
        if not (resolve(t,site+1)==0x26ec100):
            raise AssertionError()
        if not (not any(op.mnemonic.startswith("j") for pc,op in ops.items() if test+3<pc<site)):
            raise AssertionError()
        if not (not any(op.op_str.split(",")[0] in ("ebp","bpl","rbp") and op.mnemonic not in ("cmp","test")
                       for pc,op in ops.items() if start<pc<test)):
            raise AssertionError()
        out[arm["type"]]=dict(field=field["key"],test=hex(test),if_true=hex(site),
                               if_false="0x273e808",body=t.read(start,site+5-start).hex())
    if not (resolve(t,0x273e859)==0x64e6448):
        raise AssertionError()
    return out


def incoming(t,g):
    for child,parent,site,operand in [(CLONE,HANDLER,0x2e3fb42,0x64e8918),
                                      (SER,HANDLER,0x2e3fb58,SER),
                                      (SNAP,0x26eb5e0,0x26eb6a6,SNAP)]:
        if not (g.referrers(child)=={parent}):
            raise AssertionError()
        if not ([(b,x) for b,k,x in g.sites[parent] if k=="call" and t.rel.get(b,b)==child]==[(operand,site)]):
            raise AssertionError()
        pos = site+(2 if operand!=child else 1)
        if not (resolve(t,pos)==operand and resolve(t,pos+1)!=operand):
            raise AssertionError()
    if not ((DROP,"call",0x2e3fb65) in [tuple(r) for r in g.sites[HANDLER]]):
        raise AssertionError()
    ops = v.instructions(t.read(HANDLER,t.fde[HANDLER]-HANDLER),HANDLER)
    for pc,operand in [(0x2e3fb30,"r13, [rbx + 0x428]"), (0x2e3fb37,"rdi, [rsp + 0x100]"),
                       (0x2e3fb3f,"rsi, r13"), (0x2e3fb48,"rdi, [rsp + 0x908]"),
                       (0x2e3fb50,"rsi, [rsp + 0x100]"), (0x2e3fb5d,"rdi, [rsp + 0x100]")]:
        if not (ops[pc].op_str==operand):
            raise AssertionError()
    if not (g.referrers(0x26eb830)==g.referrers(0x26ebe80)=={SER}):
        raise AssertionError()
    if not (g.referrers(0x26ec100)=={SER,SNAP}):
        raise AssertionError()
    return dict(handler=[hex(HANDLER),hex(t.fde[HANDLER])],drop=[hex(DROP),hex(t.fde[DROP])],
                calls=[[hex(pc),op.bytes.hex(),op.mnemonic,op.op_str] for pc,op in ops.items()
                       if 0x2e3fb30<=pc<0x2e3fb6a],slot=hex(t.rel[0x64e8918]),
                nested_call=t.read(0x26eb6a6,5).hex())


def inventory(t,g):
    with (BASELINE/"members.tsv").open() as f:
        rows={int(r["start"],16):r for r in csv.DictReader(f,delimiter="\t")}
    with (BASELINE/"outside.tsv").open() as f:
        outside={int(r["start"],16):r for r in csv.DictReader(f,delimiter="\t")
                 if r["component"]=="info-api"}
    if not (len(rows)==3616 and len(outside)==42 and rows[SNAP]["proposal"]=="info-api"):
        raise AssertionError()
    if not (rows[HANDLER]["proposal"]==rows[DROP]["proposal"]=="info-api"):
        raise AssertionError()
    changes=[]
    for a in (CLONE,SER):
        witness=outside[a]
        if not (a not in rows and witness["referrers"]=="exclusive" and int(witness["end"],16)==t.fde[a]):
            raise AssertionError()
        indirect = 0x2ecfa0a if a==CLONE else 0x273bf6d
        if not (g.indirect[a]==[indirect] and t.read(indirect,2)==bytes.fromhex("ffe0")):
            raise AssertionError()
        row=dict(start=hex(a),end=hex(t.fde[a]),proposal="info-api",comparison="reloc",
                 evidence=f"node115-info-request-owned-{a:x}",raw_group="-",locations="-",
                 anchors="-",referrers=1,sample=hex(HANDLER))
        rows[a]=row
        changes.append(row)
    stats={c:Counter(r["comparison"] for r in rows.values() if r["proposal"]==c) for c in closure.LANE}
    if not (stats["info-api"]==dict(raw=99,reloc=437)):
        raise AssertionError()
    if not (sum(sum(x.values()) for x in stats.values())==3618):
        raise AssertionError()
    return dict(baseline=sha((BASELINE/"members.tsv").read_bytes()),
                outside=sha((BASELINE/"outside.tsv").read_bytes()),changes=changes,split=stats,
                total=Counter(r["comparison"] for r in rows.values()))


def register(rows,paths):
    evidence,source=[str(p.relative_to(ROOT)) for p in paths]
    pins={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in paths}
    registry=load()
    entries=[]
    for i,r in enumerate(rows):
        a=r["start"]
        w=dict(id=f"node115-info-request-owned-{a:x}",label=LABEL[a],target="node115",
               component="info-api",start=a,end=r["end"],target_body_sha256=r["target_sha256"],
               source_kind="Rust 1.95.0 ThinLTO, owned request model",
               boundary_basis="FDE, STT_FUNC, 55-way table, incoming and outgoing operands, unwind",
               evidence=evidence,source=dict(path=source,encoding="binary",offset=r["source_offset"],
                  length=r["bytes"],body_sha256=r["source_body_sha256"]),
               relocations=dict(path=evidence,pointer=["records",i,"relocations"]))
        hits=[e for e in registry["windows"] if e["target"]=="node115" and
              e["start"]<r["end"] and a<e["end"]]
        if not (hits==[w] or (not hits and "--register" in sys.argv)):
            raise AssertionError(hits)
        if hits:
            if not (w in json.loads(Path(SHARD).read_bytes())["windows"]):
                raise AssertionError()
        entries.append(w)
    if "--register" in sys.argv:
        pretty=Path(SHARD).read_text().startswith("{\n")
        upsert_windows(entries,shard=SHARD,evidence=pins)
        if pretty:
            Path(SHARD).write_text(json.dumps(json.loads(Path(SHARD).read_text()),indent=2)+"\n")
    else:
        if not (pins.items()<=registry["evidence_sha256"].items()):
            raise AssertionError()


def main():
    if not __debug__:
        raise RuntimeError("requires assertions")
    t=base.Target()
    profile=literals(t)
    hashes,funcs,chosen=objects("first")
    if not (hashes==objects("second")[0]):
        raise AssertionError()
    image=Image(t.raw)
    frames={r["start"]:r for r in eh_frame_records(t.raw)[1] if r["start"] in SIZE}
    helpers,names={},{}
    blob=b""
    rows=[]
    for a in (CLONE,SER):
        row=one(t,image,frames,funcs,chosen[a],a,profile,helpers,names)
        row["source_offset"]=len(blob)
        blob+=chosen[a][1][1]
        rows.append(row)
    nested=one(t,image,frames,funcs,chosen[SNAP],SNAP,profile,helpers,names)
    if not (len(names)==len(set(names.values()))==17 and len(blob)==12239):
        raise AssertionError()
    control=objects("plain")[2]
    if not (control[CLONE][1][1]==chosen[CLONE][1][1] and control[SNAP][1][1]==chosen[SNAP][1][1]):
        raise AssertionError()
    negative=compare(t,SER,control[SER])
    if not (negative["result"]=="extent mismatch" and negative["length"]==11340):
        raise AssertionError()
    negative.update(source=control[SER][1][1].hex(),fields=base.rows_for(control[SER][1]))
    g=closure.Graph(t.raw,"--cache" in sys.argv)
    doc=dict(target_sha256=base.SHA,objects=hashes,records=rows,nested=nested,helpers=helpers,
             field_profile_sha256=sha(PROFILE.read_bytes()),names=names,caller=incoming(t,g),
             declarations=[r["type"] for r in profile[0]],controls=negative,guards=guards(t,profile[0]),
             inventory=inventory(t,g),literals={hex(k):v for k,v in profile[1].items()},
             got={hex(k):[hex(a),hex(t.fde[a])] for k,(a,_) in SLOTS.items()})
    raw=(json.dumps(doc,indent=1,sort_keys=True)+"\n").encode()
    paths=HERE/"records.json",HERE/"bodies.bin"
    if "--write" in sys.argv:
        paths[0].write_bytes(raw)
        paths[1].write_bytes(blob)
    if not (paths[0].read_bytes()==raw and paths[1].read_bytes()==blob):
        raise AssertionError()
    if "--write" not in sys.argv or "--register" in sys.argv:
        register(rows,paths)


if __name__=="__main__":
    main()
