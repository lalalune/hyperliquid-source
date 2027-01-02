"""RE-001 #3914. Resolve all three OrderBuilderInfo fields and the vector callback."""
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "subbuilder", HERE.parent / "RE-001-node115-l1shared-high-subbuilder/verify.py")
sub = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sub)
from byte_progress import compare, digest, require

rates, tag3 = sub.rates, sub.tag3
START = 0x5940be0
VECTOR = 0x5b08c30
METHODS = dict(sub.METHODS, item=(sub.START,221,sub.REF), vector=(VECTOR,205,sub.REF),
               fee=(0x5960b20,293,"<probe::Decibps as core::fmt::Debug>::fmt"),
               entry=(0x167e150,274,"<core::fmt::builders::DebugList>::entry"))
ORDER = [(40,"488d35",0x454e40,b"OrderBuilderInfo",44),
         (68,"488d35",0x937b8a,b"builder",89),
         (75,"4c8d05",0x64b11a8,("user",20,1),None),
         (82,"4c8b25",0x64dfad0,"field",None),
         (106,"488d35",0x4599b8,b"fee_rate",117),
         (113,"4c8d05",0x64b6c40,("fee",8,8),None),
         (134,"488d35",0x938540,b"sub_builders",150),
         (141,"4c8d05",0x64b6c60,("vector",8,8),None),
         (206,"488d35",0x46e92e,b" }",210),
         (227,"488d35",0x46e84c,b"}",231)]
LIST = [(42,"488d35",0x46eadc,b"[",46),
        (82,"488d1d",0x64a1950,("item",8,8),None),
        (97,"488b2d",0x64dfa40,"entry",None),
        (175,"488d35",0x46e84e,b"]",179)]


def check(image, pc, body, rows, specs, endpoints, linked):
    require(len(rows) == len(specs), "field count")
    require(len({s[0] for s in specs}) == len(specs), "duplicate field offset")
    result = []
    for row,spec in zip(rows,specs):
        off, op, va, role, _ = spec
        if op not in ("4c8b25","488b2d"):
            result.extend(sub.check(image,pc,body,[row],[spec],endpoints,linked))
            continue
        require((row["offset"],row["kind"]) == (off,9), "GOT field")
        dest = tag3.decode(body,pc,off,op)
        require(image.relative.get(dest) == endpoints[role], "GOT target")
        if linked:
            require(row["addend"] == -4 and row["symbol_va"] == endpoints[role], "GOT symbol")
        else:
            require(dest == va, "node GOT slot")
        result.append(dest)
    return result


def inspect(image, record, linked):
    key = "linked" if linked else "target"
    dest = {k:v[key] for k,v in record["witnesses"].items()}
    pc = record["linked_start"] if linked else START
    # Replay the entire SubBuilder dispatch in this compilation, including
    # the separate User address crate and borrowed Decibps callback.
    item = record["witnesses"]["item"]
    inner = dict(record,linked_start=item["linked"],linked_fields=item["fields"])
    refs = dict(item=sub.inspect(image,inner,linked))
    refs["order"] = check(image,pc,image.function(pc,253),record["linked_fields"],ORDER,dest,linked)
    refs["vector"] = check(image,dest["vector"],image.function(dest["vector"],205),
                           record["witnesses"]["vector"]["fields"],LIST,dest,linked)
    refs["fee"] = rates.resolve(image,dest["fee"],image.function(dest["fee"],293),
        record["witnesses"]["fee"]["fields"],"Decibps",dest["number"],
        [dest[k] for _,_,k in rates.PAD],linked)
    return refs


def build(node):
    with tempfile.TemporaryDirectory() as d:
        path = Path(d)/"probe"
        for name in ("probe.rs","address.rs"):
            shutil.copyfile(sub.HERE/name,Path(d)/name)
        for command in [sub.LIB,sub.BIN]:
            cmd = command[:6]+["-Ccodegen-units=16"]+command[6:]
            print(" ".join(cmd))
            subprocess.run(cmd,cwd=d,check=True)
        elf = tag3.Image(path)
        pc = elf.symbol(sub.REF,253)
        sym, = [l.split()[-1] for l in subprocess.check_output(["nm","-S",path],text=True)
                .splitlines() if l.startswith(f"{pc:016x} ")]
        source,fields = rates.unlinked(Path(d),{pc:sym})[pc]
    witnesses = {k:rates.witness(node,elf,va,elf.symbol(sym,size),size)
                 for k,(va,size,sym) in METHODS.items()}
    linked,target = elf.function(pc,253),node.function(START,253)
    rel = elf.fields(pc,253)
    require([(r["offset"],r["kind"]) for r in fields] ==
            [(r["offset"],r["kind"]) for r in rel], "object fields")
    require(all(source[o:o+4] == bytes(4) for o,*_ in ORDER), "object displacements")
    require(compare(source,linked,fields)["relocation_qualified"], "link changed code")
    result = compare(source,target,fields)
    require(result["relocation_qualified"], "outer mismatch")
    record = dict(target_sha256=tag3.SHA,start=START,end=START+253,comparison=result,
                  target_body_sha256=digest(target),source_body_sha256=digest(source),
                  relocations=fields,linked_fields=rel,linked_start=pc,linked_hex=linked.hex(),
                  witnesses=witnesses)
    record["linked_refs"] = inspect(elf,record,True)
    record["target_refs"] = inspect(node,record,False)
    return source,record


def controls(node, record):
    count = 0
    dest = {k:v["target"] for k,v in record["witnesses"].items()}
    for pc,specs,rows in [(START,ORDER,record["linked_fields"]),
                          (VECTOR,LIST,record["witnesses"]["vector"]["fields"])]:
        body = node.function(pc,node.ends[pc]-pc)
        for i,(off,_,_,role,_) in enumerate(specs):
            corrupt = bytearray(body)
            corrupt[off] ^= 1
            wrong = [dict(x,kind=2 if x["kind"] == 9 else 9) if i == j else x
                     for j,x in enumerate(rows)]
            cases = [(corrupt,rows,dest),(body,wrong,dest)]
            if not isinstance(role,bytes):
                method = role[0] if isinstance(role,tuple) else role
                cases.append((body,rows,dict(dest,**{method:dest[method]+1})))
            for code,fields,endpoints in cases:
                try:
                    check(node,pc,code,fields,specs,endpoints,False)
                except ValueError:
                    count += 1
                else:
                    raise ValueError("mutation survived")
    return count


if __name__ == "__main__":
    rust = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(rust == "rustc 1.95.0 (59807616e 2026-04-14)", rust)
    print(HERE.name, tag3.SHA, rust)
    node = tag3.Image(tag3.NODE, True)
    a, b = build(node), build(node)
    require(a == b, "two-build drift")
    body, data = a
    data["rejected"] = controls(node, data)
    print("two builds agree", digest(body), "rejected", data["rejected"])
    print(hex(START), data["comparison"])
    for name, row in data["witnesses"].items():
        print(name, hex(row["target"]), row["comparison"]["equal_non_relocation_bytes"])
    for filename, payload in [("records.json", (json.dumps(data, indent=2)+"\n").encode()),
                              ("body.bin", body)]:
        path = HERE / filename
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(payload)
        else:
            require(path.read_bytes() == payload, filename + " drift")
