"""RE-001 #3929. Inner two-key stable sort in the #115 admission path."""
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
WORK = ROOT / "work/evm-pool-drift"
sys.path.insert(0,str(ROOT/"research/work-items/RE-001-node115-evm-pool-queue"))
from replay_queue import (base, compare, resolve, sha, insertion, plain_unwind, Image,
                          eh_frame_records, CORE, load, upsert_windows, closure)

START, END = 0x3de7110, 0x3de79e3
SLOT, QUICK, COPY = 0x64e9780, 0x424eb60, 0x64df508
KEY, FEE = 0x7be758, 0x7be730
DEST = [SLOT,KEY,FEE,KEY,FEE,KEY,FEE,COPY,SLOT,SLOT,COPY,KEY,FEE,COPY,KEY,FEE,COPY,SLOT]
ID = "node115-evm-pool-drift-3de7110"


def objects(label):
    hashes, pairs = {}, {}
    for prefix in ("tip","order"):
        for path in sorted((WORK/label).glob(f"tip.{prefix}.*.o")):
            obj = base.Obj(path)
            for fn in obj.funcs:
                if prefix == "tip":
                    if fn[0] != "add":
                        continue
                    addr = insertion.ADD
                else:
                    addresses = [a for a in (START,QUICK,insertion.SMALL,insertion.MEDIAN,insertion.LARGE)
                                 if insertion.NAMES[a] in fn[0]]
                    if not addresses:
                        continue
                    addr, = addresses
                if not (addr not in pairs):
                    raise AssertionError()
                pairs[addr] = obj,fn
                hashes[path.name] = sha(path.read_bytes())
    if not (len(pairs) == 6):
        raise AssertionError()
    return hashes,pairs


def trace(t,graph):
    # The caller reaches the inner sort via driftsort_main. Its quicksort
    # specialization also has a tail jump back here.
    if not (graph.referrers(START) == {insertion.LARGE,QUICK}):
        raise AssertionError()
    if not (graph.referrers(insertion.LARGE) == {insertion.ADD}):
        raise AssertionError()
    if not (graph.referrers(QUICK) == {START}):
        raise AssertionError()
    if not (t.rel[SLOT] == QUICK and t.rel[0x64e8fc8] == insertion.LARGE):
        raise AssertionError()
    sites = []
    for parent,dest,pcs in [
        (insertion.ADD,0x64e8fc8,[0x4212486]),
        (insertion.LARGE,START,[0x36e2406]),
        (QUICK,START,[0x424f385]),
        (START,SLOT,[0x3de7275,0x3de76af,0x3de7726,0x3de79cb]),
        (QUICK,SLOT,[0x424f089]),
    ]:
        if not (sorted(pc for b,k,pc in graph.sites[parent] if b == dest) == pcs):
            raise AssertionError()
        for pc in pcs:
            opcode = b"\xff\x15" if dest != START else (b"\xe9" if parent == QUICK else b"\xe8")
            if not (t.read(pc,len(opcode)) == opcode and resolve(t,pc+len(opcode)) == dest):
                raise AssertionError()
            sites.append([hex(parent),hex(t.fde[parent]),hex(pc),t.read(pc,len(opcode)+4).hex(),hex(dest)])
    return sites


def verify(t,pairs):
    obj,fn = pairs[START]
    if not (t.fde[START] == END and START+1 not in t.fde and len(fn[1]) == END-START):
        raise AssertionError()
    raw = t.read(START,END-START)
    if not ([a for a in t.bylen[len(raw)] if t.read(a,len(raw)) == raw] == [START]):
        raise AssertionError()
    if not (compare(t,START,pairs[START])["result"] == "qualified"):
        raise AssertionError()
    fields = base.rows_for(fn)
    tables, bindings = {}, []
    for r,(x,k,s,d),dest in zip(fields,fn[2],DEST,strict=True):
        if not (r["offset"] == x and d == -4 and fn[1][x:x+4] == bytes(4)):
            raise AssertionError()
        if not (resolve(t,START+x) == dest):
            raise AssertionError()
        name = s.name or obj.sections[s["st_shndx"]].name
        if dest in (KEY,FEE):
            if not (k == 2 and s["st_value"] == 0):
                raise AssertionError()
            expected = (128,120,136,152,136) if dest == KEY else (80,96,96,96,96)
            table = obj.bytes(s["st_shndx"])
            if not (struct.pack("<5Q",*expected) == table == t.read(dest,40)):
                raise AssertionError()
            if not (table != t.read(dest+8,40) and not obj.relocs.get(s["st_shndx"])):
                raise AssertionError()
            tables[hex(dest)] = table.hex()
        else:
            if not (k == 9 and name == ("memcpy" if dest==COPY else pairs[QUICK][1][0])):
                raise AssertionError()
            if not (t.read(START+x-2,2) == b"\xff\x15"):
                raise AssertionError()
        bindings.append([x,name,hex(dest)])
    frame, = [r for r in eh_frame_records(t.raw)[1] if r["start"] == START]
    unwind = plain_unwind(obj,fn,Image(t.raw),frame)
    accept = insertion.prior["leaves"]["accepted"]
    if not (accept(START,fn[1],raw,bindings) and not accept(START,fn[1],raw[:-1],bindings)):
        raise AssertionError()
    if not (not accept(START,fn[1],t.read(START+1,len(raw)),bindings)):
        raise AssertionError()
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        if not (not accept(START,fn[1],bad,bindings)):
            raise AssertionError()
    metrics = base.byte_progress.compare(fn[1],raw,fields)
    return dict(start=START,end=END,symbol=fn[0],source_sha256=sha(fn[1]),target_sha256=sha(raw),
                target=raw.hex(),bindings=bindings,tables=tables,unwind=unwind,relocations=fields,**metrics)


def register(row,evidence,source):
    pins = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in (evidence,source)}
    path,blob = pins
    window = dict(id=ID,label="core stable drift sort for EVM nonce ascending and fee descending",
                  component="evm",dependency="rust-core",target="node115",start=START,end=END,
                  target_body_sha256=row["target_sha256"],source_kind="Rust 1.95.0 ThinLTO, layout probe",
                  boundary_basis="Complete FDE, STT_FUNC, both incoming transfers, CFI and operand checks",
                  evidence=path,source=dict(path=blob,encoding="binary",offset=0,length=END-START,
                  body_sha256=row["source_sha256"]),relocations=dict(path=path,pointer=["record","relocations"]))
    registry = load()
    hits = [w for w in registry["windows"] if w["target"]=="node115" and w["start"]<END and START<w["end"]]
    if "--register" in sys.argv:
        if not (not hits or hits == [window]):
            raise AssertionError(hits)
        upsert_windows([window],shard=CORE,evidence=pins)
    else:
        if not (hits == [window] and window in json.loads(Path(CORE).read_bytes())["windows"]):
            raise AssertionError()
        if not (pins.items() <= registry["evidence_sha256"].items()):
            raise AssertionError()


def prior_controls(t,related):
    # Independently recompiled bodies, including their unplaced fields.
    controls = {}
    for packet in ("insert","filters"):
        path = ROOT/f"research/work-items/RE-001-node115-evm-pool-{packet}/records.json"
        previous = json.loads(path.read_bytes())
        if not (previous["target_sha256"] == base.SHA):
            raise AssertionError()
        for r in previous["records"]:
            a = r["start"]
            if hex(a) not in related:
                continue
            result = related[hex(a)]
            if not (result["source_sha256"] == r["source_body_sha256"]):
                raise AssertionError()
            if not (result["target_sha256"] == r["target_sha256"]):
                raise AssertionError()
            for old,new,binding in zip(r["relocations"],result["relocations"],r["bindings"],strict=True):
                if not (all(old[k]==new[k] for k in ("offset","type","addend"))):
                    raise AssertionError()
                if not (resolve(t,a+new["offset"]) == int(binding[2],16)):
                    raise AssertionError()
            controls[hex(a)] = dict(packet=packet,sha256=sha(path.read_bytes()),fields=len(r["bindings"]))
    if not (len(controls)==4):
        raise AssertionError()
    return controls


def paired_objects(label):
    functions = {}
    hashes = {}
    for path in sorted((WORK/label).glob("tip.order.*.o")):
        obj = base.Obj(path)
        hashes[path.name] = sha(path.read_bytes())
        for fn in obj.funcs:
            if not (fn[0] not in functions):
                raise AssertionError()
            functions[fn[0]] = obj,fn
    if not (len(hashes)==4):
        raise AssertionError()
    return hashes,functions


def paired(t):
    """Resolve the wrapper ambiguity with the child symbol, not equal masked text."""
    hashes,functions = paired_objects("paired")
    if not (hashes == paired_objects("repeat")[0]):
        raise AssertionError()
    matches,others = {},[]
    wrappers = [p for name,p in functions.items() if "driftsort_main" in name]
    if not (len(wrappers)==3):
        raise AssertionError()
    if not (len({f[1] for _,f in wrappers}) == 1):
        raise AssertionError()
    for obj,fn in wrappers:
        if not (len(fn[1])==258):
            raise AssertionError()
        child = fn[2][2][2].name
        inner = functions[child]
        n = len(inner[1][1])
        if n not in (2259,1971):
            others.append(dict(child=child,length=n,wrapper=fn[0]))
            continue
        outer,addr,q,m,s = ((0x36e2350,START,QUICK,0x435ee10,0x436c390) if n==2259 else
                            (0x36fc1d0,0x3e61d00,0x42ee730,0x4360630,0x4376280))
        if not (compare(t,outer,(obj,fn))["result"]=="qualified"):
            raise AssertionError()
        if not (all(compare(t,a,(obj,fn))["result"]=="qualified" for a in (0x36e2350,0x36fc1d0))):
            raise AssertionError()
        slots = [0x64df498,0x64df480,addr,0x64df4a0,0x64df498,0x36ce9d0,0x63f0a50,0x64df4c0]
        for (x,k,sym,d),b in zip(fn[2],slots,strict=True):
            if not (d == -4 and resolve(t,outer+x)==b):
                raise AssertionError()
        wrong = 0x36fc1d0 if outer==0x36e2350 else 0x36e2350
        if not (resolve(t,wrong+183)!=addr):
            raise AssertionError()
        qname, = {sym.name for _,_,sym,_ in inner[1][2] if "quicksort9" in sym.name}
        quick = functions[qname]
        names = [sym.name for _,_,sym,_ in quick[1][2]]
        if not (child in names):
            raise AssertionError()
        targets = {addr:inner,q:quick}
        for token,a in (("median3_rec",m),("insertion_sort_shift_left",s)):
            name, = [v for v in names if token in v]
            targets[a] = functions[name]
        chain = {}
        for a,pair in targets.items():
            result = compare(t,a,pair)
            if not (result["result"]=="qualified"):
                raise AssertionError()
            chain[hex(a)] = result
        drop_symbol = fn[2][5][2]
        drop = drop_symbol.name or obj.sections[drop_symbol["st_shndx"]].name.removeprefix(".text.")
        cleanup = compare(t,0x36ce9d0,functions[drop])
        if not (cleanup["result"]=="different" and cleanup["length"]==194):
            raise AssertionError()
        if not (cleanup["different_unmasked"] == list(range(22,31))):
            raise AssertionError()
        cleanup_fn = functions[drop][1]
        if not ("order..Item" in drop):
            raise AssertionError()
        if not (t.read(0x36ce9d0+22,4) == bytes.fromhex("488d7b10")):
            raise AssertionError()
        if not (resolve(t,0x36ce9d0+49) == resolve(t,0x36ce9d0+145) == 0x3d85960):
            raise AssertionError()
        cleanup.update(source=cleanup_fn[1].hex(),relocations=base.rows_for(cleanup_fn))
        if not (hex(outer) not in matches):
            raise AssertionError()
        matches[hex(outer)] = dict(symbol=fn[0],source=fn[1].hex(),relocations=base.rows_for(fn),
            child=child,targets=list(map(hex,slots)),chain=chain,cleanup=cleanup)
    if not (len(matches)==2 and len(others)==1):
        raise AssertionError()
    return dict(objects=hashes,matched=matches,other=others)


def wire_controls(t):
    # A successful Vec body also needs the right transaction drop.
    rows = {}
    for label,addr in (("wire3",0x3d85960),("wire4",0x4233530)):
        functions = {}
        for path in sorted((WORK/label).glob("tip.order.*.o")):
            obj = base.Obj(path)
            for fn in obj.funcs:
                if "drop_in_place" in fn[0]:
                    functions[fn[0]] = obj,fn
        vec, = [pair for name,pair in functions.items() if "vec..Vec$LT$order..Item$GT$$GT$17" in name]
        fn = vec[1]
        if not (len(fn[1]) == 194):
            raise AssertionError()
        result = compare(t,0x36ce9d0,vec)
        if not (result["result"] == "qualified"):
            raise AssertionError()
        symbols = [s.name for x,k,s,d in fn[2] if x in (49,145) and k==4 and d==-4]
        if not (len(symbols) == 2 and symbols[0] == symbols[1] and "TransactionSigned" in symbols[0]):
            raise AssertionError()
        child = functions[symbols[0]]
        inner = compare(t,addr,child)
        if not (inner["result"] == "qualified"):
            raise AssertionError()
        if not (resolve(t,0x36ce9d0+49) == resolve(t,0x36ce9d0+145) == 0x3d85960):
            raise AssertionError()
        result.update(source=fn[1].hex(),relocations=base.rows_for(fn))
        inner.update(source=child[1][1].hex(),relocations=base.rows_for(child[1]))
        rows[label] = dict(vector=result,child=inner,expected="0x3d85960",child_matches=addr==0x3d85960)
    if not (rows["wire3"]["vector"]["source"] == rows["wire4"]["vector"]["source"]):
        raise AssertionError()
    return rows


def run():
    t = base.Target()
    hashes,pairs = objects("first")
    if not (hashes == objects("second")[0]):
        raise AssertionError()
    row = verify(t,pairs)
    related = {}
    for a,pair in sorted(pairs.items()):
        if a == START:
            continue
        result = compare(t,a,pair)
        if not (result["result"] == ("extent mismatch" if a==insertion.LARGE else "qualified")):
            raise AssertionError()
        if a==insertion.LARGE:
            if not (result["length"] == 238 and t.fde[a]-a == 258):
                raise AssertionError()
        result.update(source=pair[1][1].hex(),relocations=base.rows_for(pair[1]))
        related[hex(a)] = result
    controls = {}
    for label,n in [("default",1584),("reverse",2275)]:
        pair = objects(label)[1][START]
        result = compare(t,START,pair)
        if not (result["result"] == "extent mismatch" and result["length"] == n):
            raise AssertionError()
        result.update(source=pair[1][1].hex(),relocations=base.rows_for(pair[1]))
        controls[label] = result
    graph = closure.Graph(t.raw,"--cache" in sys.argv)
    doc = dict(target_sha256=base.SHA,objects=hashes,record=row,related=related,
               wire=wire_controls(t),paired=paired(t),controls=controls,prior=prior_controls(t,related),imports=insertion.prior["imports"](t),sites=trace(t,graph))
    evidence,source = HERE/"records.json",HERE/"body.bin"
    raw = (json.dumps(doc,indent=1,sort_keys=True)+"\n").encode()
    if "--write" in sys.argv:
        evidence.write_bytes(raw)
        source.write_bytes(pairs[START][1][1])
    if not (evidence.read_bytes() == raw and source.read_bytes() == pairs[START][1][1]):
        raise AssertionError()
    if "--write" not in sys.argv or "--register" in sys.argv:
        register(row,evidence,source)
    print(hex(START),row["raw_equal_bytes"],"raw",row["non_relocation_bytes"],"fixed",row["bytes"],"total")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    run()
