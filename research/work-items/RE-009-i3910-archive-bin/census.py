"""RE-009 #3910. MessagePack bin dispatch to the archive byte sequence visitor."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import tempfile

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
source = ROOT / "research/work-items/RE-009-i3910-archive-system-drop/census.py"
spec = importlib.util.spec_from_file_location("system_drop", source)
system = importlib.util.module_from_spec(spec)
spec.loader.exec_module(system)
old = system.old
from check import SHA, addresses, one, require, sha, word
from visitor import compare, data, function, read, secs

WINDOW_PREFIX = "node115-storage-archive-bin-"
START, LENGTH = 0x183e710, 1983
PARENT = 0x1968f20
DYN, RESUME = addresses(data, secs)


def native():
    edge = system.edge(PARENT, 12255, 0x196958f, START)
    require(old.extent(START) == LENGTH, "visitor FDE")
    raw = read(START, LENGTH)
    ins = list(system.md.disasm(raw, START))
    require(sum(i.size for i in ins) == LENGTH, "decode")
    direct = [system.edge(START, LENGTH, i.address, i.address+5+word(i.bytes,1))
              for i in ins if i.bytes[0] == 232 and i.mnemonic == "call"]
    require([int(x[3],16) for x in direct] == [
        0x17fbb40, 0x22ebab0, 0x264e450, 0x264e250, 0x17fbb40, 0x27270f0, 0x2648e20,
        0x17fbb40, 0x247ce10, 0x24f9cd0, 0x2327e80, 0x2310540, 0x188f050, 0x1896930,
        0x18a86d0, 0x18a4f00, 0x188f050, 0x2310540, 0x18a11d0, RESUME], "direct call order")
    # Reject an apparent success edge on nonempty bin. The EvmBlock helper
    # assigns the error discriminant on its only normal return.
    first = read(0x22ebab0,147)
    ops = list(system.md.disasm(first,0x22ebab0))
    require(old.extent(0x22ebab0)==147 and sum(i.size for i in ops)==147 and
            all(not i.mnemonic.startswith(("j","ret")) for i in ops[:-1]) and
            ops[-1].mnemonic=="ret" and read(0x22ebb33,7)==bytes.fromhex("48c70302000000"),
            "first byte always fails")
    custom = system.edge(0x22ebab0,147,0x22ebb1c,0x18be120)
    checks = {0x1969560: "84d2", 0x1969578: "48c784246011000000000000",
              0x183e7c4: "4983fd02", 0x183e7c8:"7527", 0x183e74e:"48c70302000000",
              0x183ed8f:"ff5020", 0x183ebd5:"41ffd4", 0x183ec31:"41ffd4"}
    for a, s in checks.items():
        require(read(a,len(s)//2).hex()==s,"instruction "+hex(a))
    return dict(caller=edge, direct=direct, custom=custom, first_byte=first.hex(),
                caller_setup=read(0x1969549,0x1969599-0x1969549).hex(),
                sites={hex(k):v for k,v in checks.items()})


# First relocation per symbol, checked against both the type and the caller.
LINKS = {
    0x2c: ("anon",0x641ef90), 0x33: ("anon",0x641ce90),
    0x3a: ("invalid_length",0x17fbb40), 0x8e: ("U8Deserializer",0x22ebab0),
    0xf8: ("memcpy",0x64df508), 0x168: ("ReceiptWire",0x264e450),
    0x1e9: ("SystemTxWire",0x264e250), 0x368: ("L1Map",0x27270f0),
    0x433: ("OptionVisitor",0x2648e20), 0x5c4: ("BTreeMap",0x247ce10),
    0x5d0: ("VecDeque",0x24f9cd0), 0x5e6: ("_rjem_sdallocx",0x64df4a0),
    0x5f0: ("12SystemTxWire",0x2327e80), 0x63e: ("11ReceiptWire",0x2310540),
    0x68b: ("BlockBodyWire",0x188f050), 0x697: ("anon",0x642e2b8),
    0x69d: ("panic_const_add_overflow",0x64df520), 0x728: ("L1Map",0x1896930),
    0x737: ("12SystemTxWire",0x18a86d0), 0x746: ("11ReceiptWire",0x18a4f00),
    0x760: ("panic_in_cleanup",0x64df4c0), 0x7a7: ("8EvmBlock",0x18a11d0),
    0x7af: ("_Unwind_Resume",0x63f0a50),
}
SLOTS = {0x64df508: ("glob","memcpy"), 0x64df4a0: ("relative",0x635de30),
         0x64df520: ("relative",0x1681da0), 0x64df4c0: ("relative",0x1680cab)}
DATA = {0x641ef90: 16, 0x641ce90: 32, 0x642e2b8: 24}


def symbols(folder, pattern):
    entries = {}
    for path in sorted(folder.glob(pattern)):
        with path.open("rb") as f:
            elf = ELFFile(f)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                idx = sym["st_shndx"]
                if not isinstance(idx,int):
                    continue
                if sym["st_info"]["type"] == "STT_FUNC" or "anon" in sym.name:
                    name = sym.name
                elif not sym.name and sym["st_info"]["type"] == "STT_SECTION":
                    name = elf.get_section(idx).name
                    if not name.startswith(".data.rel.ro"):
                        continue
                else:
                    continue
                entries.setdefault(name,[]).append((path,idx,sym["st_value"],sym["st_size"]))
    return entries


def definition(entries, sym, owner):
    candidates = entries[sym.removeprefix(".text.")]
    return one([r for r in candidates if r[0] == owner] or candidates)


def section(row, literal=False):
    path,idx,base,n = row
    with path.open("rb") as f:
        elf = ELFFile(f)
        sec = elf.get_section(idx)
        require(base==0 and (n==sec.data_size or (literal and n==0)), "symbol extent")
        rel = elf.get_section_by_name(".rela"+sec.name)
        table = elf.get_section(rel["sh_link"])
        refs = []
        for r in rel.iter_relocations():
            s = table.get_symbol(r["r_info_sym"])
            kind,add = r["r_info_type"],r["r_addend"]
            name = s.name
            local = None
            if isinstance(s["st_shndx"],int):
                target = elf.get_section(s["st_shndx"])
                name = name or target.name
                if literal:
                    local = target.data()[s["st_value"]+add:]
            refs.append((r["r_offset"],name,kind,add,local))
        return sec.data(),refs


def record_data(row,va):
    raw,rel = section(row,True)
    off,name,kind,add,local = one(rel)
    size = DATA[va]
    require(len(raw)==size and raw==read(va,size) and kind==1 and add==0,"record")
    how,ptr = DYN[va+off]
    require(how=="relative" and off==(24 if size==32 else 0),"relative slot")
    if size==32:
        require("Expected3fmt" in name and ptr==0x5c4f180,"Expected vtable")
        value = name
    else:
        n = word(raw,8)
        payload = read(ptr,n)
        require(payload == local[:n], "relocated literal")
        value = payload.decode()
        if size==16:
            require(value=="struct EvmArchiveBlock with 5 elements","diagnostic")
        else:
            require(value.endswith("serde_core/src/de/value.rs") and
                    struct.unpack_from("<II",raw,16)==(1096,17),"overflow Location")
    print("data",hex(va),size,hex(ptr),value)
    return dict(raw=raw.hex(),offset=off,kind=kind,addend=add,pointer=hex(ptr),value=value)


def helper(row,va):
    raw,rel = section(row)
    n = old.extent(va)
    target = read(va,n)
    mask = set()
    fields = []
    for off,sym,t,a,_ in rel:
        require(t in (2,4,9) and raw[off:off+4]==bytes(4),"helper field")
        mask.update(range(off,off+4))
        fields.append([off,sym,t,a])
    require(len(mask)==4*len(fields),"overlap")
    diffs = None if n!=len(raw) else [i for i in range(n) if i not in mask and raw[i]!=target[i]]
    print("helper",hex(va),len(raw),n,"extent differs" if diffs is None else
          f"{len(diffs)} outside {len(fields)} relocations")
    return dict(raw=raw.hex(),relocations=fields,extent=n,target_sha256=sha(target),
                unmasked_differences=diffs)


def lookup(table):
    key = one(k for k in table if "EvmArchiveBlock" in k and "9visit_seqI" in k
              and "SeqDeserializer" in k and "VecVisitor" not in k and "Copied" in k)
    row = one(table[key])
    return key,row


def evidence(build):
    trace = native()
    table = symbols(build/"model","test.alt_evm_decode.*.rcgu.o")
    sym,row = lookup(table)
    obj = row[0]
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        (Path(tmp)/obj.name).symlink_to(obj.resolve())
        refs,target,body = compare(tmp,sym,START,LENGTH)
        raw,_,fde,lsda = function(tmp,sym)
    require(row[2:]==(0,LENGTH) and len(refs)==47 and raw==body and len(lsda)==148,"extent")
    require(RESUME==0x63f0a50 and all(DYN[a]==t for a,t in SLOTS.items()),"GOT/PLT")
    cie = old.check_cie(obj,sym,old.FDE[START],DYN)
    bindings,helpers,literals = {},{},{}
    for off,(token,dest) in LINKS.items():
        name,kind,add = refs[off]
        require(token in name and name not in bindings,"symbol "+hex(off))
        bindings[name]=dest
        if dest in DATA:
            literals[hex(dest)] = record_data(definition(table,name,obj),dest)
        elif dest not in SLOTS and dest!=RESUME:
            helpers[hex(dest)] = helper(definition(table,name,obj),dest)
    print("helpers",len(helpers))
    require(len(helpers)==15 and {a for a,h in helpers.items() if h["unmasked_differences"]!=[]} ==
            {"0x188f050","0x247ce10","0x1896930"}, "helper results")
    require(set(bindings)=={s for s,_,_ in refs.values()}, "unbound symbol")
    placed = bytearray(raw)
    fields = []
    mask = set()
    for off,(name,t,add) in sorted(refs.items()):
        va = bindings[name]
        require(t==(2 if va in DATA else 9 if va in SLOTS else 4) and add==-4, "RELA")
        struct.pack_into("<i",placed,off,va+add-START-off)
        mask.update(range(off,off+4))
        fields.append(dict(symbol=name,type=t,addend=add,offset=off,width=4,destination=hex(va)))
    require(placed==target,"placed image")
    for off in range(LENGTH):
        bad = placed.copy()
        bad[off] ^= 1
        require(bad!=target,"bit flip")
    for off in refs:
        bad = placed.copy()
        struct.pack_into("<i",bad,off,word(bad,off)+1)
        require(bad!=target,"shifted symbol")
    bad = placed.copy()
    for i,j in [(0x168,0x1e9),(0x1e9,0x168)]:
        struct.pack_into("<i",bad,i,bindings[refs[j][0]]-4-START-i)
    require(bad!=target,"swapped 114-byte visitors")
    matches = [a for a in old.FDE if old.extent(a)==LENGTH and
               all(i in mask or x==y for i,(x,y) in enumerate(zip(read(a,LENGTH),raw)))]
    require(matches==[START],"twin search")
    print("PASS unique FDE, truncation, shift, 1983 flips, 47 destination shifts and swapped vector visitors")
    control = symbols(build/"x86_64-unknown-linux-gnu/release/deps",
                      "*alt_evm_decode-*.00.rcgu.o.rcgu.o")
    alt,other = lookup(control)
    neg,_ = section(other)
    require(len(neg)==1988,"unmodified control")
    print("original probe",len(neg),sha(neg))
    rec = dict(start=START,end=START+LENGTH,symbol=sym,source_offset=0,
               source_body_sha256=sha(body),target_sha256=sha(target),placed_sha256=sha(placed),
               raw_equal=sum(a==b for a,b in zip(body,target)),relocations=fields,
               fde=hex(old.FDE[START]),object_cfi=fde[21:].hex(),**cie,
               target_fde=read(old.FDE[START],len(fde)).hex(),lsda=hex(old.FDE[START]+17+
               word(read(old.FDE[START]+17,4),0)),lsda_bytes=lsda.hex())
    return dict(target_sha256=SHA,records=[rec],trace=trace,helpers=helpers,literals=literals,
                negative=dict(symbol=alt,body=neg.hex())),body


def main(args):
    print("RE-009 #3910 Linux x86-64 node #115", SHA)
    doc,raw = evidence(args.build)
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
        label = 'EvmArchiveBlock MessagePack binary sequence visitor'
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", target="node115",
                            start=start, end=end, evidence=c, target_body_sha256=r["target_sha256"],
                            source_kind="rustc 1.95.0 ThinLTO serde derive with archive types",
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
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    main(ap.parse_args())
