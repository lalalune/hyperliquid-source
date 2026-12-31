"""Rebuild and check the MessagePack collection field writers on node #115."""

import argparse
from hashlib import sha256
import json
from functools import cache
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WAVE = "RE-002-node115-rmp-serde-json-monomorph-census"
HSE = "RE-002-i3929-harness-same-extent-wave3"
WRITER = "&mut rmp_serde::encode::FallibleWriter"
BUF = "alloc::vec::Vec<u8>"
SET = "alloc::collections::btree::set::BTreeSet<primitive_types::H160>"
START, INDEX = 0x282f450, 132
PEER = 0x282f510
VAULT = "RE-001-i3925-vaults-btreeset-collect-seq"


def digest(raw):
    return sha256(raw).hexdigest()


def require(ok, what):
    if not ok:
        raise ValueError(what)


def pinned(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


@cache
def demangle(name):
    raw = subprocess.check_output(["c++filt","-s","rust",name]).decode().strip()
    raw = re.sub(r"\.llvm\.\d+$","",raw)
    # Ignore the Rust crate disambiguator, as in the original census.
    return re.sub(r"\[[0-9a-f]+\]","",raw)


def fields(links):
    return [dict(offset=p,width=4,kind=k,addend=a) for p,k,a,s in links]


def compiler(base, objects):
    parser = runpy.run_path(str(base / "RE-001-node115-lock-name/rebuild.py"))
    methods, provenance = {}, {}
    for path in sorted(objects.glob("field.*.rcgu.o")):
        obj = parser["Object"](path.read_bytes())
        for fn in obj.syms:
            name, kind, sec, offset, size = fn
            if not sec or not size or kind != 2:
                continue
            if not any(k in name for k in ("4Risk","serialize_field","collect_seq","reserve_and_handle",
                                           "write_str","write_array_len")):
                continue
            role = demangle(name)
            if not (role.startswith(("<typed::Risk as","rmp::encode::write_array_len::",
                                     "rmp::encode::str::write_str::","<alloc::raw_vec::RawVecInner")) or
                    (role.endswith(SET+">") and ("serialize_field::" in role or "collect_seq::" in role))):
                continue
            body = obj.symbol_bytes(fn)
            require(not offset and body == obj.section(sec), "whole compiler STT_FUNC")
            refs = sorted((p, k, a, parser["name"](obj, ref)) for p,k,a,ref in obj.rels(sec))
            keys = {p: obj.section(t[2]) if t[1] == 3 else obj.symbol_bytes(t)
                    for p,k,a,t in obj.rels(sec) if k == 2 and t[1] in (1,3) and t[2]}
            require(name not in methods, "distinct compiler symbol "+name)
            methods[name] = body, refs, keys
            provenance[name] = dict(object=path.name, section=sec, symbol=name)
    return methods, provenance


def generate(base, objects):
    root = base.parents[1]
    sys.path.insert(0, str(root / "tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents
    old = json.loads(pinned(base / HSE / "census.json",
        "9fd00a10d71ca2d9bfe4a0589d8fe7b19645be98e2ba803675f660a895699ae8"))
    prior = pinned(base / HSE / "bodies.bin",
        "49bde577b926c9d01e93618c215151f39ba18bcd38e27ac061eb4397ed72f2ed")
    linked = json.loads(pinned(base/"RE-002-node115-rmp-encode-link/linked-comparison.json",
        "3b38eac43e897ec8c3096c84a58072212ca80c09ce98cb1ea32447f920db4897"))
    require(old["target_sha256"] == linked["target_sha256"] == TARGET, "target identity")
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

    def target(v):
        return read(".text", v, frames[v] - v)

    def witness(name, dest):
        code, links, _ = methods[name]
        raw = target(dest)
        result = compare(code, raw, fields(links)) if len(code) == len(raw) else None
        return dict(role=demangle(name), start=dest, bytes=len(code), native_bytes=len(raw),
                    compiler_sha256=digest(code), target_sha256=digest(raw), comparison=result)


    def archive(directory, doc, doc_pin, code_pin, starts):
        page = json.loads(pinned(base/directory/doc, doc_pin))
        require(page.get("target_binary", {}).get("sha256",
                    page.get("target_sha256")) == TARGET, "archive target")
        blob = pinned(base/directory/"bodies.bin", code_pin)
        for v in starts:
            x, = [r for r in page.get("records",page.get("windows")) if r["start"] == v]
            off = x.get("source_offset",x.get("source_body_offset"))
            raw = target(v)
            body = blob[off:off+len(raw)]
            require(x["end"] == frames[v] and digest(body) == x["source_body_sha256"] and
                    x.get("target_body_sha256", digest(raw)) == digest(raw), "archived STT_FUNC")
            comp = compare(body, raw, x["relocations"])
            require(comp["relocation_qualified"], "archived compiler agreement")
            symbol = x.get("symbol", x.get("source_symbol"))
            archives[v] = dict(start=v, end=frames[v], packet=directory, symbol=symbol,
                               compiler_sha256=digest(body), native_sha256=digest(raw), comparison=comp)

    archives = {}
    archive("RE-005-node115-wave20-rmp-serde-a-census", "windows.json",
        "f2a304f0613ec250fa25763be953104a1f81d6d8d7c037c51cff1438c7116c96",
        "46402e8afcb11ecb26387406ec4007448d8257485863890e423e73df54babfaf",
        [0x25e7940,0x25e7c10,0x25e8750,0x25e8bf0])
    archive(VAULT, "records.json",
        "b4b0575102697b7548c7376aad9e0bce13e7b95b6e5891db5ba66b38720e35de",
        "d484ca9421b0ced389f2dbc20be7fc83820034a25340099b0226a6dac3a78300", [0x2228ba0])
    archive("RE-010-alt-action-serializers", "comparison.json",
        "250123f56244dd94c00a882bb4135c7c326d79540308b78932913c22567f2208",
        "835593cf48c2a8498ffbd85660a1592aa1d29e88d677c557b1f3be810a4f48e3", [0x223a820])
    archive(WAVE, "census.json",
        "07022372d7230b3b163819fb3386bcd938472b14fb7915394865b8b848f5a987",
        "b3a97a0f77a8103d15e5209fb5cf58b43e99dd4f6e7b1493bf7c5cdc12d3fd67", [PEER])
    for v in (0x25e7940,0x25e7c10,0x25e8750,0x25e8bf0):
        r, = [r for r in linked["records"] if r["id"]==f"node115-w20-rmp-serde-a-{v:x}"]
        require(r["sha256"]==archives[v]["native_sha256"] and
                r["unlinked_sha256"]==archives[v]["compiler_sha256"], "RMP helper references")
    states = json.loads(pinned(base/"RE-008-clearinghouse-user-states-115/evidence.json",
        "9e38eaed9240396e3bb3f50c87d470dd75ac028232e64ec76ee8f34f113edd05"))
    layout = {x["name"]:int(x["offset"],16) for x in states["user_states_fields"]}
    require(states["sha256"]==TARGET and states["user_states_size"]=="0xe8" and
            layout==dict(user_to_state=0,open_order_tracker=72,asset_to_oi_szi=144,users_with_positions=176,
                         ar=200,check_all_users_for_liquidatables=224), "UserStates layout")
    require(target(0x446b620)[325:332]==bytes.fromhex("4881c3c8000000") and call(0x446b620,339)==0x44f4ad0 and
            address(0x44f4ad0,23)==0x7d1677 and read(".rodata",0x7d1677,2)==b"ar", "JSON field peer")

    s = parts[".rela.dyn"]
    reloc = struct.iter_unpack("<QQq",read(".rela.dyn",s["address"],s["size"]))
    got = {addr:to for addr,kind,to in reloc if kind==8}
    old_row = old["records"][INDEX]
    offset = old_row["source_offset"]
    prev = prior[offset:offset+189]
    raw = target(START)
    require(old_row["id"]=="node115-i3929-hse3-282f450" and old_row["start"]==START and
            old_row["end"]==frames[START] and old_row["dependency"]=="vendored-crates" and
            old_row["crate"]=="rmp_serde" and old_row["source_body_sha256"]==digest(prev) and
            old_row["target_body_sha256"]==digest(raw), "previous HSE3")
    before = compare(prev,raw,old_row["relocations"])
    require(len(raw)==189 and before["non_relocation_difference_offsets"]==[57,58] and
            before["raw_equal_bytes"]==171 and prev[57:59]==b"f5" and
            raw[31:36]==bytes.fromhex("41c60400a2") and raw[52:59]==bytes.fromhex("6641c704006172"),
            "native fixstr key and prior negative")
    require(raw[4:6]==b"\x0f\x85" and raw[72]==0xe9 and
            address(START,6)==address(START,73)==0x2228ba0 and
            call(START,109)==call(START,163)==0x231e050, "native branches")
    require(address(PEER,6)==address(PEER,70)==0x223a820 and
            call(PEER,43)==0x25e8750 and address(PEER,18)==0x5f69bf and
            read(".rodata",0x5f69bf,2)==b"ar" and target(PEER)[26]==2, "non-inline ar key")

    # Distinguish the two callers and the output writers on both paths.
    rows = [
        (BUF, START, 0x274fba0, 748, 508, 0x2228ba0, 0x25e7c10, 0x25e8bf0, 0x227e1b0,
         712, 465, [0x274fd70,0x274fe41,0x274fea4],[424,647,746]),
        (WRITER, PEER, 0x27502f0, 668, 416, 0x223a820, 0x25e7940, 0x25e8750, 0x227e2e0,
         719, 456, [0x2750462,0x275053c,0x27505a5],[413,650,754]),
    ]
    keys = [b"users_with_positions",b"open_order_tracker",b"oracle"]
    edges,neighbors = [],[]
    for w,v,caller,np,nq,seq,count,string,finish,cp,cq,pcs,qs in rows:
        for p,d in [(np,v),(nq,seq)]:
            arg = 296 if d==v else 272
            suffix = "4889e74c89f6e8" if w==BUF else "488d7c24084c89f6e8"
            require(call(caller,p)==d and target(caller)[:p].endswith(
                    bytes.fromhex("498d97")+struct.pack("<I",arg)+bytes.fromhex(suffix)), "native field address")
            edges.append([caller,p,d])
        for pc,key in zip(pcs,keys):
            dest = address(pc,3)
            require(read(".text",pc,3)==bytes.fromhex("488d35") and
                    read(".text",pc+7,5)==b"\xba"+struct.pack("<I",len(key)) and
                    read(".rodata",dest,len(key))==key, "caller keys")
            neighbors.append([pc,dest,key.decode()])
        for p,d in [(155,count),(324,0x2387b20),(395,string),(462,0x25e8bf0),(540,finish)]:
            require(call(seq,p)==d and d in frames, "native collection flow")
            edges.append([seq,p,d])
        require(target(seq)[298:301]==bytes.fromhex("488b1d") and
                got[address(seq,301)]==0x2eabb50, "hex formatter slot")
        for p in (367,434):
            require(target(seq)[p:p+10]==bytes.fromhex("be2a000000b914000000") and
                    target(seq)[p+19:p+21]==b"\xff\xd3", "20-byte input and 42-byte output")

    def named(role):
        symbol, = [s for s in methods if demangle(s)==role]
        return symbol

    def ref(name,p):
        symbol, = [s for q,k,a,s in methods[name][1] if q==p and k==4 and a==-4]
        require(methods[name][0][p:p+4]==bytes(4), "unmodified call")
        return symbol

    probes = []
    actual = None
    for variant in ("actual","control","rmp15"):
        methods, units = compiler(base,objects/variant/"objects")
        key = b"f5" if variant=="control" else b"ar"
        for w,v,caller,np,nq,seq,count,string,finish,cp,cq,pcs,qs in rows:
            outer = named(f"<typed::Risk as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<{w}>>")
            name = ref(outer,cp)
            role = (f"<rmp_serde::encode::Compound<{w}, rmp_serde::config::DefaultConfig> "
                    f"as serde_core::ser::SerializeStruct>::serialize_field::<{SET}>")
            require(demangle(name)==role and all(methods[outer][2][q]==k for q,k in zip(qs,keys)),
                    "typed caller and field")
            suffix = "4889e74c89fee8" if w==BUF else "488d7c24084c89fee8"
            for p,arg in ((cp,296),(cq,272)):
                require(methods[outer][0][:p].endswith(bytes.fromhex("498d96")+struct.pack("<I",arg)+
                        bytes.fromhex(suffix)), "compiler field argument")
            collect = ref(name,6)
            require(collect==ref(outer,cq)==ref(name,73 if w==BUF else 70) and
                    demangle(collect)==(f"<&mut rmp_serde::encode::Serializer<{w}> as "
                        f"serde_core::ser::Serializer>::collect_seq::<&{SET}>"), "typed set calls")
            parent = witness(outer,caller)
            helper = witness(collect,seq)
            require(parent["bytes"]==(1459 if w==BUF else 1139) and helper["bytes"]==(1204 if w==BUF else 1174)
                    and parent["comparison"] is None and helper["comparison"] is None, "retain unequal projections")
            literals = witness(named(f"rmp::encode::str::write_str::<{w}>"),string)
            require(literals["comparison"] is None, "different string writer")
            array = witness(named(f"rmp::encode::write_array_len::<{w}>"),count)
            if variant=="rmp15":
                require((w==WRITER and array["bytes"]==735 and array["comparison"] is None) or
                        (w==BUF and array["bytes"]==291 and
                         array["comparison"]["non_relocation_difference_offsets"]==[23,25,26]),
                        "0.8.15 helper control")
            else:
                require(array["compiler_sha256"]==archives[count]["compiler_sha256"] and
                        array["comparison"]==archives[count]["comparison"], "0.8.14 array length")
            body, links, data = methods[name]
            fields_here = fields(links)
            result = witness(name,v)
            require(all(body[p:p+4]==bytes(4) for p,k,a,s in links), "unchanged RELA")
            probe = dict(variant=variant, key=key.decode(), compiler=units[name], field=result,
                         caller=parent, compiler_operand=cp, sequence=helper, string=literals, array=array)
            if w==BUF:
                reserve = ref(name,109)
                require(reserve==ref(name,163) and demangle(reserve)==
                        "<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>",
                        "reserve symbol")
                cap = witness(reserve,0x231e050)
                require(cap["comparison"]["relocation_qualified"] and cap["comparison"]["raw_equal_bytes"]==130,
                        "reserve helper")
                probe["reserve"] = cap
                require(fields_here==old_row["relocations"] and body[57:59]==key and
                        [(p,k,a) for p,k,a,s in links]==[(p,4,-4) for p in (6,73,109,163)], "key and calls")
                if variant=="control":
                    require(body==prev and result["comparison"]==before, "reproduce original negative")
                elif variant=="actual":
                    actual,rel,symbol = body,fields_here,role
                else:
                    require(actual==body, "unchanged field across versions")
            else:
                require(data=={18:key} and result["compiler_sha256"]==archives[PEER]["compiler_sha256"] and
                        result["comparison"]==archives[PEER]["comparison"], "different key in same peer instructions")
            probes.append(probe)
            print(variant,hex(v),result["comparison"]["raw_equal_bytes"],"/",len(body),
                  "array",array["bytes"],"/",array["native_bytes"],
                  "qualified",bool(array["comparison"] and array["comparison"]["relocation_qualified"]))

    body = actual
    domain = sorted(v for v in frames if frames[v]==v+189)
    scores = [compare(body,target(v),rel) for v in domain]
    matches = [v for v,r in zip(domain,scores) if r["relocation_qualified"]]
    shapes = [[v,address(v,6),address(v,73),call(v,109),call(v,163)] for v in matches]
    require(len(domain)==182 and shapes==[
        [START,0x2228ba0,0x2228ba0,0x231e050,0x231e050],
        [0x44f84f0,0x4152580,0x4152580,0x43bd910,0x43bd910],
        [0x5b682a0,0x52808c0,0x52808c0,0x5963a10,0x5963a10]], "different callee groups")
    require([v for v,s,t,r,q in shapes if s==t==0x2228ba0 and r==q==0x231e050]==[START],
            "only the HSE3 callee group")
    comp = compare(body,raw,rel)
    require(comp["raw_equal_bytes"]==comp["equal_non_relocation_bytes"]==173, "complete literals")
    occupied = {r["offset"]+j for r in rel for j in range(4)}
    require(len(occupied)==16, "disjoint RELA")
    for p in set(range(189))-occupied:
        bad = bytearray(body)
        bad[p] ^= 1
        require(not compare(bytes(bad),raw,rel)["relocation_qualified"], "corrupt literal")
    for i, field in enumerate(rel):
        require(not compare(body,raw,rel[:i]+rel[i+1:])["relocation_qualified"], "missing RELA")
        p = field["offset"]
        bad = bytearray(raw)
        bad[p] ^= 1
        require(compare(body,bytes(bad),rel)["relocation_qualified"] and
                START+p+4+struct.unpack_from("<i",bad,p)[0]!=address(START,p),
                "changed destination under literal equality")
    for shift in (-1,1):
        require(not compare(body,read(".text",START+shift,189),rel)["relocation_qualified"], "shifted FDE")
    row = dict(id=old_row["id"],start=START,end=frames[START],symbol=symbol,
               source_offset=0,source_body_sha256=digest(body),target_body_sha256=digest(raw),
               relocations=rel,comparison=comp,previous_index=INDEX,previous_sha256=digest(prev),
               previous_comparison=before,domain=domain,
               scores=[[r["raw_equal_bytes"],len(r["non_relocation_difference_offsets"])] for r in scores])
    report = dict(target_sha256=TARGET,source_sha256=digest(body),records=[row],probes=probes,shapes=shapes,
                  archives=list(archives.values()),edges=edges,neighbors=neighbors,layout=layout)
    print("173/189, 3 shapes among 182 FDEs, 1 in this callee group. 16 unresolved bytes. No helper credit.")
    print("Rejected 173 flips, 4 missing fields and 2 shifts. Detected 4 changed destinations.")
    return {"comparison.json":(json.dumps(report,separators=(",",":"), sort_keys=True)+"\n").encode(),"bodies.bin":body}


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

