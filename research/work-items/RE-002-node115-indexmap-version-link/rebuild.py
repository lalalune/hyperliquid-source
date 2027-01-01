"""Compare indexmap location profiles and place lookups with the compatible public release."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
import argparse
import json
from pathlib import Path
import runpy
import struct
import tarfile

PACKET = Path(__file__).resolve().parent
A = runpy.run_path(str(PACKET.parent/"RE-002-node115-hashbrown-raw-link/rebuild.py"))
R,Z,S,T,digest,fields,require,read = (A[k] for k in ("R","Z","S","T","digest","fields","require","read"))
F = R["F"]
VERSIONS = "952aab8f001ea3600eb6c8182fdaa1877db40beb11d4e2c9afebc77609d10608"
LOCK = "de7ee2f3a0315836043f939cbf8746bbdd4efca551dbce025252959f3e7c638a"
MAP = b"/indexmap-2.10.0/src/map.rs"
CORE = b"/indexmap-2.10.0/src/map/core.rs"
VENDOR = b"/z_vendor/indexmap/src/map.rs"
LINES = (("src/map.rs","let entry = &self.as_entries()[i]",26),
         ("src/map.rs","let entry = &mut self.as_entries_mut()[i]",30),
         ("src/map/core.rs","Some(mem::replace(&mut self.entries[i].value",56),
         ("src/map/core.rs","let try_add = try_capacity - entries.len();",19))


def versions(p,args):
    payload = (PACKET/"versions.json").read_bytes()
    require(digest(payload)==VERSIONS and digest((args.new/"Cargo.lock").read_bytes())==LOCK,"new lock and versions")
    hashes = json.loads(payload)
    old = args.vd/"harness"
    # The only permitted manifest delta is the pin in the five indexmap libraries.
    changed = []
    for src in sorted(old.rglob("*.rs")):
        require(src.read_bytes()==(args.new/src.relative_to(old)).read_bytes(),"unchanged harness source")
    for src in sorted(old.rglob("Cargo.toml")):
        rel = src.relative_to(old)
        original = src.read_bytes()
        updated = original.replace(b'indexmap = { version = "=2.7.1"',b'indexmap = { version = "=2.10.0"')
        require((args.new/rel).read_bytes()==updated,"manifest "+str(rel))
        if original!=updated:
            changed.append(str(rel))
    require(len(changed)==5,"five dependency pins")
    orig = (old/"Cargo.lock").read_bytes()
    expected = orig.replace(b'name = "indexmap"\nversion = "2.7.1"',b'name = "indexmap"\nversion = "2.10.0"')
    expected = expected.replace(hashes["2.7.1"].encode(),hashes["2.10.0"].encode())
    require(expected==(args.new/"Cargo.lock").read_bytes(),"only indexmap changed")
    sites = defaultdict(list)
    for file in ("src/map.rs","src/map/core.rs"):
        suffix = b"/z_vendor/indexmap/"+file.encode()
        require(p.ro.count(suffix+b"\0")==1,"unique vendor source file")
        end = p.ro.index(suffix+b"\0")+len(suffix)
        start = p.ro.rindex(b"\0",0,end)+1
        for pos,addr in p.slots.items():
            if addr==p.base+start:
                z,n,line,col = struct.unpack("<QQII",read(p.relro,pos,24))
                if not z and n==end-start:
                    sites[file,line,col].append(pos)
    reports = {}
    for version,sha in hashes.items():
        name = "indexmap-"+version
        archive = args.archives/(name+".crate")
        require(digest(archive.read_bytes())==sha,"source checksum "+version)
        with tarfile.open(archive,"r:gz") as tf:
            files = {file:tf.extractfile(name+"/"+file).read() for file,_,_ in LINES}
            revision = json.loads(tf.extractfile(name+"/.cargo_vcs_info.json").read())["git"]["sha1"]
        checks = []
        for file,pattern,col in LINES:
            # First shared indexing expression in map.rs is the get method.
            line = next(i for i,s in enumerate(files[file].decode().splitlines(),1) if pattern in s)
            checks.append(dict(file=file,line=line,column=col,addresses=sorted(sites[file,line,col])))
        reports[version] = dict(sha256=sha,upstream=revision,markers=checks,
                                files={k:digest(data) for k,data in files.items()})
    compatible = [v for v,report in reports.items() if all(t["addresses"] for t in report["markers"])]
    require(compatible==["2.10.0"],"only compatible four-marker profile in the tested set")
    return reports,changed


def key_for(p,obj,s):
    path,line,col = S["R"]["source_location"](*p.resolve(obj,s))
    suffix, = [key for key in (MAP,CORE,R["RAW"]) if path.endswith(key)]
    return R["CORE"] if suffix==CORE else suffix,line,col


def witness(p,options,excluded=None):
    # Dynamic descriptors for map.rs are separate from the raw table/core runs.
    labels,_,_ = S["external_refs"](p.text,p.rows | (excluded or {}),set())
    events = []
    frames = sorted(p.frames)
    for dst in options:
        for q in labels[dst]:
            fn = frames[bisect_right(frames,q)-1]
            if fn not in p.rows and q+7<=p.frames[fn] and read(p.text,q,3)==b"\x48\x8d\x15":
                events.append((q,fn,dst))
    return sorted(events)


def select(w):
    return w["crate"]=="indexmap" and (
        "12get_index_of17h" in w["source_symbol"] and w["bytes"]==244 or
        "3get17h" in w["source_symbol"] and w["bytes"] in (140,147) or
        "16swap_remove_full17h" in w["source_symbol"] and w["bytes"]==734)


def link(p,obj,ref,table,lit,callees):
    j,k,a,s = ref
    if s.name in p.imports:
        return R["static_link"](p,obj,ref,table)
    owner,t = p.resolve(obj,s)
    sec = owner.get_section(t["st_shndx"])
    if k==2:
        if sec.name.startswith(".rodata"):
            value,opts = p.literal(owner,t)
            require(value==b"index not found" and lit in opts,"expect message")
            return F["field"](ref,"message",lit,value.decode())
        key = key_for(p,obj,s)
        return F["field"](ref,"location",table[key],R["display"](key))
    if k==9 and "panicking" in sec.name:
        return R["static_link"](p,obj,ref,table)
    helper,fn,hits = p.function(owner,t)
    where, = hits
    blob = helper.get_section(fn["st_shndx"]).data()
    require(len(blob)==fn["st_size"]==p.frames[where]-where and not fn["st_value"],"unique helper")
    if where in p.rows:
        require(where in callees and "12get_index_of" in sec.name,"already independently placed lookup")
    else:
        require(any(x in sec.name for x in ("4hash17h","4find17h","assert_failed","expect_failed")),
                "outside helper role")
    support = dict(callee=where,unlinked=digest(blob),name=T["report_name"](fn.name))
    return F["field"](ref,"callee" if k==4 else "GOT",where if k==4 else p.slot_for(where),support)


def compare(args):
    p = S["Placement"](args.deps)
    releases,changed = versions(p,args)
    compiled,identities = R["sources"](p,args,select)
    require(len(p.rows)==len(compiled)==8,"eight selected census functions")
    markers = releases["2.10.0"]["markers"]
    map_sites = witness(p,markers[0]["addresses"])
    edges,external,calls,sets,components,bridges,enclosed = A["groups"](p,R["PATHS"])
    anchor = R["RAW"],1886,29
    msgkey = R["CORE"],75,10
    labels = defaultdict(list)
    for q,fn,dst in edges[msgkey]:
        # Outside two-register argument setup for expect_failed.
        data = read(p.text,q-7,14)
        if q-7>=fn and data[:3]==b"\x48\x8d\x3d" and data[7:10]==b"\x48\x8d\x15":
            literal = q+struct.unpack_from("<i",data,3)[0]
            if p.ro[literal-p.base:literal-p.base+15]==b"index not found":
                labels[dst].append((q-7,fn,literal))
    predicted,support,controls = {},{},[]
    for v,row in sorted(p.rows.items()):
        obj,t,body,refs = compiled[row["source"]["body_sha256"]]
        is_get = "3get17h" in t.name
        index = sorted(map_sites if is_get else edges[anchor])
        pos = bisect_left(index,(v,))
        before,after = index[pos-1:pos+1]
        require(before[1]!=after[1] and before[2]==after[2],"bracketing descriptors")
        support[v] = dict(before=before,after=after)
        lit = None
        if is_get:
            table = {(MAP,762,26):before[2]}
            others = markers[0]["addresses"]
        else:
            table = sets[components[before[2]]]
            others = [tab[anchor] for tab in sets.values() if anchor in tab]
            if "16swap_remove_full" in t.name:
                refs_out = sorted(labels[table[msgkey]])
                (lit,) = {x[2] for x in refs_out}
                require(any(q<v for q,_,_ in refs_out) and any(q>v for q,_,_ in refs_out),
                        "independent bracketing literal witnesses")
                support[v]["outside_messages"] = refs_out
        links = [link(p,obj,ref,table,lit,predicted) for ref in refs]
        predicted[v] = links,[]
        tests = []
        for f in links:
            if f["role"]=="location" and f["destination"]==before[2]:
                j = f["offset"]
                values = [struct.pack("<i",dst+f["addend"]-v-j).hex() for dst in sorted(others) if dst!=before[2]]
                require(values and read(p.text,v+j,4).hex() not in values,"alternate positions")
                tests.append(dict(offset=j,displacements=values))
        require(tests,"alternate descriptor controls")
        controls.append(dict(id=row["id"],fields=tests))
    inputs = dict(templates=identities,baseline_sha256=Z["REGISTRY"],census=R["CENSUS"],lock=LOCK,
                  old_lock=R["LOCK"],updated=changed,releases=releases,support=support,controls=controls)
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    require(len(json.loads(result["linked-comparison.json"])["records"])==8 and
            json.loads(result["partial-comparison.json"])["all_fields"]=={"unresolved":0,"placed":65,"relocations":65},
            "complete version placements")
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("vd",type=Path)
    parser.add_argument("new",type=Path)
    parser.add_argument("archives",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
