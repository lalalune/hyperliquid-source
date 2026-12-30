"""RE-009 #3910. Distinguish archive writer row cleanup from callback cleanup."""
import argparse
from elftools.elf.elffile import ELFFile
import importlib.util
import json
from pathlib import Path

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
source = ROOT / "research/work-items/RE-009-i3910-archive-system-drop/census.py"
spec = importlib.util.spec_from_file_location("system_drop", source)
system = importlib.util.module_from_spec(spec)
spec.loader.exec_module(system)
old = system.old
from check import SHA, addresses, one, require, sha, word
from visitor import compare, data, function, read, secs

WINDOW_PREFIX = "node115-storage-archive-row-release-"
STORE, CALLBACK, NEGATIVE = 0x57e3180, 0x51c4ee0, 0x3fbb420
# First occurrences of the eight distinct direct child symbols in the object.
CHILD = {
    0x29: ("hlevm..BlockBody", 0x57db6f0, 0x51b9ce0),
    0x38: ("alloc..vec..Vec", 0x5b4c8f0, 0x5b4c8f0),
    0x66: ("Entries", 0x5b4df60, 0x5b4df60),
    0x12d: ("btree..map..IntoIter", 0x5254400, 0x5254400),
    0x14c: ("maps..Map", 0x57dcb00, 0x57dcb00),
    0x239: ("receipts..Receipt", 0x57e33f0, 0x51c5340),
    0x245: ("sys..SystemTx", 0x57e52c0, 0x51c7b30),
    0x254: ("maps..Input", 0x57de2b0, 0x51bc630),
}


def evidence(folder):
    syms = [(p,k,n) for p in folder.glob("*.rcgu.o") for k,n in old.symbols(p).items()]
    candidates = sorted((n,k,p) for p,k,n in syms if "drop_in_place$LT$evm_block_node_176cc20..rows..BlockAndReceipts$GT$17h" in k)
    require([n for n,_,_ in candidates] == [555,620], "two specializations")
    _, sym, obj = candidates[1]
    raw, refs, fde, lsda = function(folder, sym)
    small = function(folder, candidates[0][1])[0]
    require(len(raw) == 620 and len(small) == 555 and len(refs) == 22, "extent")
    mask = {o+i for o in refs for i in range(4)}

    def diff(a):
        return [i for i,(x,y) in enumerate(zip(raw,read(a,620))) if i not in mask and x != y]

    matches = [a for a in old.FDE if old.extent(a) == 620 and not diff(a)]
    require(matches == [CALLBACK,STORE], "copy set")
    require(old.extent(NEGATIVE) == 620 and diff(NEGATIVE) == [13,16,20,23,24], "ABI control")
    dyn, resume = addresses(data, secs)
    require(resume == 0x63f0a50 and dyn[0x64df4a0] == ("relative",0x635de30) and
            dyn[0x64df4c0] == ("relative",0x1680cab), "runtime")
    panic = one({s for s,_,_ in refs.values() if "panic_in_cleanup" in s})
    runtime = {"_rjem_sdallocx":0x64df4a0, panic:0x64df4c0, "_Unwind_Resume":resume}
    edges = [system.edge(0x5828a30,1355,x,STORE) for x in (0x5828eb9,0x5828f68)]
    edges += [system.edge(0x51fc3e0,494,x,CALLBACK) for x in (0x51fc5a3,0x51fc5bb)]
    results, peer, helpers = [], [], {}
    for index,addr in enumerate((STORE,CALLBACK),1):
        links = runtime.copy()
        for off, child in CHILD.items():
            name, kind, add = refs[off]
            dest = child[index]
            require(child[0] in name and kind == 4 and add == -4, "child symbol")
            links[name] = dest
            if hex(dest) in helpers:
                continue
            symbol = name.removeprefix(".text.")
            size = one(n for _,k,n in syms if k == symbol)
            body, rels, _, _ = function(folder, symbol)
            native = old.extent(dest)
            require(len(body) == size, "helper symbol extent")
            if size == native:
                compare(folder, symbol, dest, native)
            else:
                require((size,native) == {0x29:(446,429), 0x38:(161,407), 0x66:(221,431)}[off],
                        "helper extent negative")
                print("unmatched child",hex(dest),size,native)
            helpers[hex(dest)] = dict(symbol=symbol, raw=body.hex(), fields=rels,
                                      native_size=native, target_sha256=sha(read(dest,native)),
                                      qualified=size == native)
        require(set(links) == {s for s,_,_ in refs.values()}, "all symbols bound")
        for off,(s,kind,_) in refs.items():
            if kind == 4:
                edges.append(system.edge(addr,620,addr+off-1,links[s]))
        rels, target, body = compare(folder,sym,addr,620)
        require(body == raw and rels == refs, "object")
        wrong = links.copy()
        wrong[refs[0x29][0]] = CHILD[0x29][3-index]
        require(system.relocate(raw,refs,addr,wrong) != target, "wrong body drop")
        records = results if addr == STORE else peer
        old.place(obj,sym,addr,620,refs,target,raw,links,fde,lsda,dyn,80,records,bytearray())
        records[0].update(source_body_sha256=sha(raw), raw_equal=sum(a==b for a,b in zip(raw,target)),
                          placed_sha256=sha(system.relocate(raw,refs,addr,links)),
                          relocations=[dict(offset=o, width=4, symbol=s, type=k, addend=a,
                                            destination=hex(links[s])) for o,(s,k,a) in refs.items()])
    require(len(helpers) == 12 and sum(x["qualified"] for x in helpers.values()) == 9,"helpers")
    print("PASS 2 x 620 flips, 2 x 22 destination shifts, wrong block drops, shift and truncation")
    print("9/12 distinct helper comparisons qualified. Exclude 555 bytes and",hex(NEGATIVE),diff(NEGATIVE))
    return dict(target_sha256=SHA,records=results,callback=peer,edges=edges,helpers=helpers,
                alternate_sha256=sha(small), negative=dict(start=NEGATIVE,
                target_sha256=sha(read(NEGATIVE,620)), unmasked_differences=diff(NEGATIVE))),raw


def vectors(build):
    # Recover the two native Vec operations together in the independent archive crate.
    paths = list((build/"release/deps").glob("block_join-*.node115_archive_block-*.rcgu.o.rcgu.o"))
    owner = one(p for p in paths if any("alloc..vec..Vec" in k and "4drop17h" in k and n == 431
                                        for k,n in old.symbols(p).items()))
    table = old.symbols(owner)
    vec, sysvec = (one(k for k,n in table.items() if "alloc..vec..Vec" in k and "4drop17h" in k
                      and n == size) for size in (407,431))
    wrappers = [(p,k) for p in paths for k,n in old.symbols(p).items() if n == 94
                and "Vec$LT$node115_archive_block..wire..ReceiptWire$GT$" in k]
    require(len(wrappers) == 3, "receipt wrapper count")
    with old.tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        folder = Path(tmp)
        for i,(p,k) in enumerate(wrappers):
            local = folder/str(i)
            local.mkdir()
            (local/p.name).symlink_to(p.resolve())
            require(function(local,k)[1][8] == (vec,4,-4), "ReceiptWire type")
        (folder/owner.name).symlink_to(owner.resolve())
        require(function(folder,sysvec)[0] == source.with_name("bodies.bin").read_bytes(), "system vector")
        receipt = function(folder,vec)[1][0x17a][0]
        log = function(folder,receipt)[1][0xbd][0]
        require("wire..ReceiptWire" in receipt and "alloy_primitives..log..Log" in log, "log type")
        records = []
        dyn, resume = addresses(data,secs)
        for name,va,size,length in [(vec,0x5b4c8f0,407,44),(receipt,0x5b1bfc0,239,32)]:
            require(table[name] == size, "receipt size")
            refs,target,buf = compare(folder,name,va,size)
            _,_,fde,lsda = function(folder,name)
            panic = one({s for s,_,_ in refs.values() if "panic_in_cleanup" in s})
            links = {receipt:0x5b1bfc0, log:0x5b1cfa0, "_Unwind_Resume":resume,
                     "_rjem_sdallocx":0x64df4a0, panic:0x64df4c0}
            old.place(owner,name,va,size,refs,target,buf,links,fde,lsda,dyn,length,records,bytearray())
            records[-1].pop("source_offset")
        blocks = [(p,k,n) for p in sorted((build/"release/deps").glob("block_join-*.block_join.*.rcgu.o"))
                  for k,n in old.symbols(p).items() if "alloy_consensus..block..BlockBody" in k
                  and n in (429,446)]
        require(sorted(n for _,_,n in blocks) == [429]+[446]*6, "block copies")
        seen = {}
        for i,(p,k,n) in enumerate(blocks):
            local = folder/f"block{i}"
            local.mkdir()
            obj = local/p.name
            obj.symlink_to(p.resolve())
            buf,fields,fde,lsda = function(local,k)
            if n in seen:
                require(seen[n] == (buf,lsda), "duplicate code")
                continue
            seen[n] = buf,lsda
            va = 0x57db6f0 if n == 429 else 0x51b9ce0
            _,target,_ = compare(local,k,va,n)
            panic = one({s for s,_,_ in fields.values() if "panic_in_cleanup" in s})
            tx = fields[0x31][0]
            require("alloy_consensus..transaction" in tx and fields[0x161][0] == tx and
                    "alloc..vec..Vec" in fields[0x189][0], "block fields")
            links = {tx:0x5b11010, fields[0x189][0]:0x57e5060 if n==429 else 0x51c7860,
                     "_Unwind_Resume":resume, "_rjem_sdallocx":0x64df4a0, panic:0x64df4c0}
            if n == 429:
                require("core..option..Option" in fields[0x195][0], "withdrawals")
                links[fields[0x195][0]] = 0x57e5030
            old.place(obj,k,va,n,fields,target,buf,links,fde,lsda,dyn,48,records,bytearray())
            records[-1].pop("source_offset")
        return dict(placements=records, system_vector=sysvec, wrapper_count=len(wrappers))


TABLES = {"shared":0x6404008, "promotable_even":0x64040e8,
          "promotable_odd":0x64040c0, "static":0x64bc5a8}
SLOTS = ["clone","to_vec","to_mut","is_unique","drop"]


def dispatch(build):
    dyn,_ = addresses(data,secs)
    methods, tables = {}, {}
    for p in sorted((Path(build)/"release/deps").glob("block_join-*.bytes-*.rcgu.o")):
        with p.open("rb") as stream:
            elf = ELFFile(stream)
            syms = elf.get_section_by_name(".symtab")
            for s in syms.iter_symbols():
                n = s["st_size"]
                if not n:
                    continue
                sec = elf.get_section(s["st_shndx"])
                if s["st_info"]["type"] == "STT_FUNC" and s.name.startswith("_ZN5bytes5bytes"):
                    require(n == sec.data_size and not s["st_value"], "method extent")
                    rel = elf.get_section_by_name(".rela"+sec.name)
                    fields = []
                    if rel:
                        for r in rel.iter_relocations():
                            field = syms.get_symbol(r["r_info_sym"])
                            fields.append([r["r_offset"],r["r_info_type"],r["r_addend"],
                                           field.name or elf.get_section(field["st_shndx"]).name])
                    methods[s.name] = sec.data(), fields
                if n != 40 or not sec.name.startswith(".data.rel.ro."):
                    continue
                rel = elf.get_section_by_name(".rela"+sec.name)
                if not rel:
                    continue
                slots = [(r["r_offset"],r["r_info_type"],r["r_addend"],
                          syms.get_symbol(r["r_info_sym"]).name) for r in rel.iter_relocations()]
                if not slots or not any("bytes5bytes" in x[3] and "_drop" in x[3] for x in slots):
                    continue
                role = one(k for k in TABLES if k+"_drop" in slots[-1][3])
                require(role not in tables and sec.data_size == 40 and not s["st_value"],"table")
                tables[role] = sec.data(), slots
    require(set(tables)==set(TABLES),"families")
    for a,sites in [(STORE, [0x57e319e]), (0x5b4df60,[0x5b4e00b]),
                    (0x5b4c8f0,[0x5b4c996,0x5b4ca13])]:
        ops = system.md.disasm(read(a,old.extent(a)),a)
        require([op.address for op in ops if op.mnemonic=="call" and op.bytes.hex()=="ff5020"] == sites,
                "payload slot")
    reached = {}
    result = {}
    for role,va in TABLES.items():
        raw,slots = tables[role]
        require(len(slots)==5 and raw==read(va,40)==bytes(40),"file backing")
        dests = []
        for index,(off,kind,add,name) in enumerate(slots):
            require((off,kind,add)==(index*8,1,0),"ABS64")
            stem = "promotable" if role.startswith("promotable") and index==3 else role
            require(stem+"_"+SLOTS[index]+"17h" in name,"method order")
            how,dest = dyn[va+off]
            buf,fields = methods[name]
            require(how=="relative" and old.extent(dest)==len(buf),"method FDE")
            mask=set()
            for o,k,a,_ in fields:
                require(k in (2,4,9) and 0<=o<=len(buf)-4 and buf[o:o+4]==bytes(4),"method RELA")
                mask.update(range(o,o+4))
            target=read(dest,len(buf))
            require(len(mask)==4*len(fields) and all(i in mask or x==y
                    for i,(x,y) in enumerate(zip(buf,target))),"method text "+name)
            require(dest not in reached or name==reached[dest]["symbol"],"alias")
            reached[dest]=dict(symbol=name,raw=buf.hex(),fields=fields,target_sha256=sha(target),
                               raw_equal=sum(x==y for x,y in zip(buf,target)))
            dests.append(hex(dest))
        require(len(set(dests))==5 and all(dyn[va+i*8]!=dyn[va+32] for i in range(4)),
                "drop slot aliases another method")
        print(role,hex(va),dests)
        result[role]=dict(address=hex(va),slots=slots,addends=dests)
    require(len(reached)==19 and sum(x["raw_equal"] for x in reached.values())==1660 and
            sum(len(x["fields"]) for x in reached.values())==79,"method totals")
    print("distinct",len(reached),"bytes",sum(len(x["raw"])//2 for x in reached.values()))
    return dict(node=SHA,tables=result,methods={hex(a):r for a,r in reached.items()})

def main(args):
    print("RE-009 #3910 Linux x86-64 node #115", SHA)
    doc,raw = evidence(args.build/"objects")
    doc["archive_build"] = vectors(args.archive_build)
    doc["payload_candidates"] = dispatch(args.archive_build)
    for file,buf in [("bodies.bin",raw),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        if args.write:
            (HERE/file).write_bytes(buf)
        require((HERE/file).read_bytes() == buf,file)
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    for r in records:
        start, end = r['start'], r['end']
        label = 'Archive writer BlockAndReceipts drop'
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", dependency="rust-core", target="node115",
                            start=start, end=end, evidence=c, target_body_sha256=r["target_sha256"],
                            source_kind="rustc 1.95.0 ThinLTO core with archive layout model",
                            boundary_basis="Complete ELF FDE, STT_FUNC, xrefs, CIE and CFI",
                            source=dict(path=b, encoding="binary", offset=r["source_offset"],
                                        length=end-start, body_sha256=r["source_body_sha256"]),
                            relocations=dict(path=c, pointer=["records",len(windows),"relocations"])))
    return dict(windows=windows, evidence_sha256={b: bodies_sha, c: census_sha})


def register_storage():
    from register_census_delta import register
    index = ROOT/"research/byte-windows.json"
    shard = ROOT/"research/byte-windows/fp-storage.json"
    old = index.read_bytes()
    require(shard.relative_to(ROOT).as_posix() in json.loads(old)["shards"], "storage shard")
    register(HERE)
    doc, storage = json.loads(index.read_bytes()), json.loads(shard.read_bytes())
    new = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    require(len(new) == 1, "registered rows")
    storage["windows"].extend(new)
    doc["windows"] = [w for w in doc["windows"] if w not in new]
    shard.write_text(json.dumps(storage, separators=(",", ":"))+"\n", encoding="utf-8")
    fmt = dict(indent=2) if old.startswith(b"{\n") else dict(separators=(",", ":"))
    index.write_text(json.dumps(doc, ensure_ascii=False, **fmt)+"\n", encoding="utf-8")


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('archive_build', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    main(ap.parse_args())
