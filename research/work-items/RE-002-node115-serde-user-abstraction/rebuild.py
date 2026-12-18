"""Check the UserState sequence reader and identify its enum by all eleven names."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HSE = "RE-002-i3929-harness-same-extent-wave2"
START, OTHER, CALLER = 0x1d706d0, 0x3eee8b0, 0x1e7f640
INDEX = 142
APP = "RE-010-alt-action-deserializers"
NAMES = ["d","default","dexAbstraction","e","disabled","i","z","u","unifiedAccount","p","portfolioMargin"]
WRONG = ["registerAndAssociateNamedOutcomeFromTemplate","registerQuestionFromTemplate",
         "registerStandaloneOutcomeFromTemplate","settleOutcome","settleQuestion"]


def digest(raw):
    return sha256(raw).hexdigest()


def require(ok, what):
    if not ok:
        raise ValueError(what)


def pinned(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def demangle(name):
    raw = subprocess.check_output(["c++filt","-s","rust",name]).decode().strip()
    # Ignore the Rust crate disambiguator, as in the original census.
    return re.sub(r"\[[0-9a-f]+\]","",raw)


def fields(links):
    return [dict(offset=p,width=4,kind=k,addend=a) for p,k,a,s in links]


def collect(base,objects):
    parser = runpy.run_path(str(base/"RE-001-node115-lock-name/rebuild.py"))
    methods = {}
    data = {}
    for path in sorted(objects.glob("tuple_readers-*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name,k,sec,off,n = fn
            if k!=2 or not sec or not n:
                continue
            if n not in (109,303,291,385,718,285,279,155,6667,350):
                continue
            if not any(k in name for k in ("UserState","UserAbstraction","SubDeployerVariant",
                                          "next_element","deserialize")):
                continue
            require(not off and obj.section(sec)==obj.symbol_bytes(fn),"whole STT_FUNC")
            links = sorted((p,k,a,(parser["name"](obj,s),*s[1:])) for p,k,a,s in obj.rels(sec))
            require(name not in methods,"duplicate compiler method")
            methods[name] = obj.symbol_bytes(fn),links
            data[name] = obj, fn, path.name
    return methods,data


def generate(base,objects):
    root=base.parents[1]
    sys.path.insert(0,str(root/"tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents
    pinned(HERE/"probe/Cargo.toml","b9fe3e75f7b5e32f1a1814ea5eecbf32aacefea41c154268cce23816aa849aac")
    pinned(HERE/"probe/Cargo.lock","acf5c5178477ef71063e37457d7a8a372e2581da5bba5393abc7d2af29c8a5e7")
    pinned(HERE/"probe/src/main.rs","ab2848e0b97d8dc820636a20249325d4c74e9ddb1ae60c721f60bdbc4c0ab814")
    old = json.loads(pinned(base/HSE/"census.json",
        "41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2"))["records"]
    archive = pinned(base/HSE/"bodies.bin",
        "b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0")
    image = pinned(root/"artifacts/node/115/hl-node",TARGET)
    parts = {s["name"]:s for s in sections(image)}
    frames = {f["start"]:f["end"] for f in fde_extents(image)[1] if f["section"]==".text"}

    def read(section,v,n):
        s = parts[section]
        d = v-s["address"]
        require(0<=d<=s["size"]-n,"ELF bounds")
        start = s["offset"]+d
        return image[start:start+n]

    def address(v,p):
        return v+p+4+struct.unpack("<i",read(".text",v+p,4))[0]

    def call(v,p):
        require(read(".text",v+p-1,1)==b"\xe8", "direct call")
        return address(v,p)

    s = parts[".rela.dyn"]
    relas = struct.iter_unpack("<QQq",read(".rela.dyn",s["address"],s["size"]))
    slots = {p:a for p,k,a in relas if k == 8}


    doc = json.loads(pinned(base/APP/"comparison.json",
        "7a063108cfc63b4962f4704cc6217242996f8ebc4316618a3c9a94fdb11ee71b"))
    blob = pinned(base/APP/"bodies.bin",
        "45d7961dd26e7dd5d5f903325fbcba7eef78b9f0b167e3e4ff1c96620847d5b7")
    source = doc["sources"][1350]
    require(doc["target_sha256"]==TARGET and "SubDeployerVariant" in source["symbol"], "control identity")
    pos = source["source_offset"]
    original = blob[pos:pos+718]
    require(digest(original)==source["source_body_sha256"], "shared decoder projection")
    methods,data = collect(base,objects)

    def target(v):
        return read(".text",v,frames[v]-v)

    def ref(name,off):
        s, = [s[0] for p,k,a,s in methods[name][1] if p==off]
        return s

    def witness(v,name):
        code,links = methods[name]
        require(v in frames,"missing callee")
        target = read(".text",v,frames[v]-v)
        score = compare(code,target,fields(links)) if len(code)==len(target) else None
        return dict(start=v,end=frames[v],symbol=demangle(name),source_sha256=digest(code),
                    target_sha256=digest(target),source_bytes=len(code),comparison=score)

    def qualified(test):
        return test["comparison"] is not None and test["comparison"]["relocation_qualified"]


    def table_words(name,p):
        obj,fn,_ = data[name]
        table, = [t for off,k,a,t in obj.rels(fn[2]) if off==p and k==2 and a==-4]
        rels = sorted(obj.rels(table[2]))
        require([(i,k,a) for i,k,a,s in rels]==[(i*16,1,0) for i in range(len(rels))], "name array")
        words = [obj.symbol_bytes(s).decode() for i,k,a,s in rels]
        pairs = b"".join(struct.pack("<QQ",0,len(w)) for w in words)
        require(obj.symbol_bytes(table)==pairs, "compiler name lengths")
        return words,pairs

    def branch_table(name,p,v,count):
        obj,fn,_ = data[name]
        baseoff,section = next((a+4,t[2]) for off,k,a,t in obj.rels(fn[2]) if off==p and k==2)
        addr = address(v,p)
        entries = [(off-baseoff,k,a,t) for off,k,a,t in sorted(obj.rels(section))
                   if baseoff<=off<baseoff+4*count]
        require([(i,k,t[2]) for i,k,a,t in entries]==[(i*4,2,fn[2]) for i in range(count)],
                "compiler jump table")
        dests = [v+a-i for i,k,a,t in entries]
        native = [addr+x for x, in struct.iter_unpack("<i",read(".rodata",addr,4*count))]
        require(dests==native and all(v<=t<frames[v] for t in native), "jump targets")
        return dict(origin=addr,targets=dests)

    def picked(size,term):
        name, = [s for s,(body,links) in methods.items() if len(body)==size and term in demangle(s)]
        return name

    def reader(arg):
        return picked(109, "next_element::<"+arg+">")

    right = reader("tuple_readers::UserAbstraction")
    wrong = reader("tuple_readers::SubDeployerVariant")
    option = reader("core::option::Option<bool>")
    boolean = reader("bool")
    body, links = methods[right]
    rel = fields(links)
    for name in [right,wrong,option,boolean]:
        code,jumps = methods[name]
        require("SeqAccess<serde_json::read::StrRead>" in demangle(name) and
                [(p,k,a) for p,k,a,s in jumps]==[(19,4,-4),(66,4,-4)] and
                all(code[p:p+4]==bytes(4) for p,k,a,s in jumps), "sequence operands")
    require(body==methods[wrong][0] and body[100]==5 and methods[option][0][100]==3 and
            methods[boolean][0][100]==2 and ref(right,66)!=ref(wrong,66), "enum control")
    starts = sorted(v for v in frames if frames[v]==v+109)
    scores = [compare(body,target(v),rel) for v in starts]
    matches = [v for v,r in zip(starts,scores) if r["relocation_qualified"]]
    require(len(starts)==202 and matches==[START,OTHER], "complete domain")
    observations = []
    for v,look,outer,unit,variant,visit,table in [
        (START,0x1dbe700,0x2416260,0x1e1fd30,0x1dee3a0,0x23c5330,0x642f2b0),
        (OTHER,0x3f4cb30,0x3c2a060,0x3fb8420,0x3f7f170,0x3bdd050,0x6476060),
    ]:
        require(call(v,19)==look and call(v,66)==outer and call(outer,128)==unit and
                call(outer,219)==variant and call(unit,202)==call(variant,176)==visit, "dispatch paths")
        current, = [r for r in doc["records"] if r["start"]==outer]
        require(current["source"]==1350 and current["end"]==frames[outer] and
                frames[outer]==outer+718, "original record")
        trials = {}
        for name,label in [(right,"UserAbstraction"),(wrong,"SubDeployerVariant")]:
            dec = ref(name,66)
            direct = ref(dec,128)
            tagged = ref(dec,219)
            leaf = ref(direct,202)
            require(leaf==ref(tagged,176) and all(label in demangle(s) for s in (dec,direct,tagged,leaf)),
                    "typed compiler methods")
            require(methods[dec][0]==original, "full decoder projection")
            chain = [witness(v,name),witness(look,ref(name,19)),witness(outer,dec),
                     witness(unit,direct),witness(variant,tagged),witness(visit,leaf)]
            require(all(map(qualified,chain[:-1])), "shared compiler shape")
            rejected = name==wrong
            words,pairs = table_words(leaf,251 if rejected else 243)
            if rejected:
                require(words==WRONG and len(methods[leaf][0])==279 and
                        chain[-1]["comparison"] is None and len(target(visit))==285, "wrong enum leaf")
            else:
                require(qualified(chain[-1]) and words==NAMES and address(visit,243)==table and
                        read(".data.rel.ro",table,len(pairs))==pairs, "name table")
                for i,w in enumerate(words):
                    require(read(".rodata",slots[table+i*16],len(w))==w.encode(), "ordered alias")
                word_paths = [branch_table(leaf,20,visit,15),branch_table(leaf,51,visit,23)]
                require(read(".text",visit+247,5)==b"\xb9\x0b\0\0\0", "unknown-variant length")
            trials[label] = dict(witnesses=chain,words=words,rejected=rejected)
        observations.append(dict(start=v,decoder=outer,matcher=visit,table=table,branches=word_paths,trials=trials))
        print(hex(v),hex(outer),hex(visit),"two paths, 11 names, 38 jump slots, 279/285 control rejected")

    # Identify the field independently of the payload parser. In the native
    # dispatch table the ASCII 'a' case maps to ordinal 8.
    parent = picked(6667,"tuple_readers::UserState")
    require(ref(parent,2005)==ref(right,66) and ref(parent,5943)==right and
            ref(parent,5985)==option, "compiler map and sequence calls")
    key = ref(parent,437)
    require(call(CALLER,673)==0x23c0620 and call(CALLER,2154)==0x2416260 and
            call(CALLER,3512)==START and call(CALLER,3550)==0x1d71af0, "map and sequence caller")
    require(frames[CALLER]==CALLER+4188 and address(CALLER,3456)==0x6424bb0 and
            slots[0x6424bc8]==0x2420ac0 and address(0x2420ac0,14)==0x456830 and
            read(".rodata",0x456830,16)==b"struct UserState" and
            target(0x2420ac0)[18:]==b"\xba\x10\0\0\0\xff\xe0", "expected struct")
    require(qualified(witness(0x23c0620,key)), "UserState key body")
    key_table = branch_table(key,52,0x23c0620,50)
    selected = key_table["targets"][ord("a")-ord("C")]
    require(selected==0x23c06a9 and read(".text",selected,2)==b"\xb1\x08", "field a")
    native_table = address(CALLER,696)
    branch = native_table+struct.unpack("<i",read(".rodata",native_table+32,4))[0]
    require(native_table==0x5d0594 and branch==0x1e7fd40 and
            read(".text",branch,5)==b"\x80\x7c\x24\x3e\x05" and
            read(".text",0x1e7fe89,4)==b"\x48\x83\xfe\x3a", "field a map arm")
    sibling = witness(0x1d71af0,option)
    require(qualified(sibling) and call(0x1d71af0,19)==0x1dbe700 and
            call(0x1d71af0,66)==0x22acb10, "Option<bool> peer shape")

    row = old[INDEX]
    off = row["source_offset"]
    prev = archive[off:off+109]
    require(row["id"]=="node115-i3929-hse2-1d706d0" and row["start"]==START and
            row["end"]==frames[START] and row["dependency"]=="vendored-crates" and
            row["crate"]=="serde_core" and row["relocations"]==rel and prev==methods[option][0] and
            digest(prev)==row["source_body_sha256"] and digest(target(START))==row["target_body_sha256"],
            "HSE2 negative identity")
    before = compare(prev,target(START),rel)
    result = compare(body,target(START),rel)
    require(before["non_relocation_difference_offsets"]==[100] and
            before["raw_equal_bytes"]==102 and result["raw_equal_bytes"]==103 and
            result["equal_non_relocation_bytes"]==101, "raw comparison")
    obj,fn,path = data[right]
    record = dict(id=row["id"],start=START,end=frames[START],symbol=demangle(right),
                  compiler=dict(object=path,section=fn[2],symbol=right),source_offset=0,
                  source_body_sha256=digest(body),target_body_sha256=digest(target(START)),relocations=rel,
                  previous_index=INDEX,previous_sha256=digest(prev),previous_comparison=before,comparison=result,
                  domain=starts,scores=[[r["raw_equal_bytes"],len(r["non_relocation_difference_offsets"])] for r in scores])
    occupied = {p+j for p,k,a,s in links for j in range(4)}
    for p in set(range(109))-occupied:
        bad = bytearray(body)
        bad[p] ^= 1
        require(not compare(bytes(bad),target(START),rel)["relocation_qualified"], "literal corruption")
    for i,p in enumerate((19,66)):
        require(not compare(body,target(START),rel[:i]+rel[i+1:])["relocation_qualified"], "missing field")
        bad = bytearray(target(START))
        bad[p] ^= 1
        require(compare(body,bytes(bad),rel)["relocation_qualified"] and
                START+p+4+struct.unpack_from("<i",bad,p)[0]!=address(START,p), "changed destination")
    for shift in (-1,1):
        require(not compare(body,read(".text",START+shift,109),rel)["relocation_qualified"],"shifted FDE")
    report = dict(target_sha256=TARGET,source_sha256=digest(body),records=[record],observations=observations,
                  caller=witness(CALLER,parent),keys=witness(0x23c0620,key),key_branches=key_table,
                  field_index=8,case_address=branch,sibling=sibling,original_decoder_index=1350)
    print("102 -> 103/109 direct. 101/101 outside RELA. One HSE2 row, no raw exact or peer credit.")
    print("Rejected 101 flips, 2 missing fields and 2 shifts. Detected 2 changed destinations.")
    return {"comparison.json":(json.dumps(report,separators=(",",":"))+"\n").encode(),"bodies.bin":body}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--objects",type=Path,required=True)
    cli.add_argument("--evidence-root",type=Path,default=HERE.parent)
    cli.add_argument("--output-dir",type=Path)
    args = cli.parse_args()
    base = args.evidence_root.resolve()
    objects = args.objects
    for name,raw in generate(base,objects).items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            (args.output_dir/name).write_bytes(raw)
        else:
            require((HERE/name).read_bytes() == raw, "replay "+name)
        print(digest(raw),name)


if __name__ == "__main__":
    main()

