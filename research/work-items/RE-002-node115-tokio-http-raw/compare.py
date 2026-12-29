"""RE-002 #3929. Check raw local links and their caller, target and table references on Linux x86-64 node #115."""
import argparse
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

if not __debug__:
    raise RuntimeError("Run without -O")

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")


def module(name, path, digest):
    assert sha256(path.read_bytes()).hexdigest() == digest, path
    spec = importlib.util.spec_from_file_location(name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


vt = module("vtables", ITEMS/"RE-002-node115-tokio-error-vtables/compare.py",
            "ec6678576e635266a696e61f50b971d788af380287a4912d7ca3d9714bc52936")


def field(body, u, p):
    return struct.unpack_from("<i", body, p)[0]+u+p+4


def output(args, files):
    for name, content in files.items():
        if not isinstance(content, bytes):
            content = (json.dumps(content, sort_keys=True, separators=(",", ":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir/name).write_bytes(content)
        elif name == "local.json":
            original = vt.get(HERE/name, "c94baf9bf446bab4c925fcb950fa92afffb6ea298100f9d64a2fe82cee88696a")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content, name
        print(name, vt.digest(content))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--input-root", type=Path, default=Path.cwd())
    parser.add_argument("--strict-local", action="store_true")
    args = parser.parse_args()
    args.target_dir = args.target_dir.resolve()
    if args.build:
        assert not args.target_dir.exists()
        version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
        assert version == "rustc 1.95.0 (59807616e 2026-04-14)"
    output(args, collect(args))


http = module("http_pairs", ITEMS/"RE-002-node115-tokio-http-pairs/compare.py",
              "af65937fd2ae99610bfcb50eb132e96799dc6652a6a00a79fb8c24463f84d0c3")

# Name, local address, node address, required compiler symbol fragment.
SITES = [
    ("h2_drop", 0x218710, 0x2e853e0, "ptr37drop_in_place$LT$h2..error..Error$GT$"),
    ("h2_source", 0x2189d0, 0x2e856a0, "error5Error6source"),
    ("h2_cause", 0x226bf0, 0x2e8a1a0, "error5Error5cause"),
    ("h2_provide", 0x218a00, 0x2e856d0, "error5Error7provide"),
    ("io_result", 0x2c63d0, 0x161a620, "ptr81drop_in_place$LT$core..result..Result$LT$$LP$$RP$$C$std..io..error..Error"),
    ("short_backtrace", 0x224bb0, 0x2c7bb70, "sys9backtrace28__rust_begin_short_backtrace"),
    ("dwo_result", 0x279020, 0x5c73150, "result6ResultRIBH_INtNtB4_6option6Option"),
]
RELATED = [
    ("h2_io", 0x218810, 0x2e854e0, "drop_in_place$LT$std..io..error..Error"),
    ("h2_display", 0x13bf90, 0x179c1e0, "h2..error..Error$u20$as$u20$core..fmt..Display"),
    ("h2_debug", 0x218a60, 0x2e85740, "h2..error..Error$u20$as$u20$core..fmt..Debug"),
    ("h2_type_id", 0x218a20, 0x2e856e0, "error5Error7type_id"),
    ("h2_description", 0x2189b0, 0x2e85670, "error5Error11description"),
    ("io_error", 0x2c6300, 0x161a550, "drop_in_place$LT$std..io..error..Error"),
    ("io_guard", 0x2c61e0, 0x1619d80, "thread_local20abort_on_dtor_unwind"),
    ("lang_closure", 0x2114d0, 0x292c5c0, "rt10lang_start28_"),
    ("lang_shim", 0x211510, 0x292e230, "FnOnce40call_once"),
    ("dwo_drop", 0x278d10, 0x5c72e40, "addr2line4unit7DwoUnit"),
    ("once_61", 0x26f4c0, 0x5c689a0, "cell4onceINtB3_8OnceCell"),
    ("once_83", 0x26f500, 0x5c689e0, "cell4onceINtB3_8OnceCell"),
]
EDGES = [
    ("h2_drop",48,"h2_io"),("io_result",5,"io_error"),("dwo_result",1,"dwo_drop"),
    ("io_guard",10,"io_result"),("lang_closure",5,"short_backtrace"),("lang_shim",5,"short_backtrace"),
    ("once_61",32,"dwo_result"),("once_83",54,"dwo_result"),
]


def table(image, base, n):
    values = struct.unpack(f"<{n}Q",image.read(image.dr,base,8*n))
    return [image.rel.get(base+i*8,q) for i,q in enumerate(values)]


def references(image, addr, error, start):
    display = addr["h2_display"]
    drop = addr["h2_drop"]
    assert table(image,error,15)==[
        drop,40,8,display,drop,40,8,addr["h2_debug"],display,error,addr["h2_source"],
        addr["h2_type_id"],addr["h2_description"],addr["h2_cause"],addr["h2_provide"]]
    assert table(image,start,6)==[0,8,8,addr["lang_shim"],addr["lang_closure"],addr["lang_closure"]]
    for name,pos,kind in EDGES:
        u = addr[name]
        assert field(image.body(u),u,pos)==addr[kind]
    desc = addr["h2_description"]
    intro = image.read(image.ro,field(image.body(desc),desc,3),40)
    typ = addr["h2_type_id"]
    token = image.read(image.ro,field(image.body(typ),typ,6),16)
    return dict(error_tables=[error,error+32],lang_table=start,
                description=intro.decode("ascii"),type_id=token.hex())


def compiler(folder):
    exe = vt.Image(folder/"release/hl_hf_probe")
    roles = {v:name for name,v,_,_ in SITES+RELATED}
    hints = {v:hint for name,v,_,hint in SITES+RELATED}
    symbols = {s:roles[v] for v in roles for s in exe.names[v] if hints[v] in s}
    assert len(symbols)==len(roles)
    positions,files = {},set()
    for line in (folder/"src/hl_hf_probe.map").read_text(encoding="utf-8").splitlines():
        if ":(.text." not in line:
            continue
        loc,lma,size,align,entry = line.split(maxsplit=4)
        q = int(loc,16)
        if q not in roles:
            continue
        assert q == int(lma,16) and len(exe.body(q)) == int(size,16)
        obj,section = entry.removesuffix(")").split(":(")
        file = folder/"release/deps"/Path(obj).name
        files.add(file)
        key = file.name,section
        assert key not in positions
        positions[key] = q
    pieces,manifest = {},[]
    for o,b in vt.objects(files,symbols.get):
        key = o["object"],o["section"]
        if key not in positions:
            continue
        u = positions[key]
        assert u not in pieces and o["family"]==roles[u] and o["symbol"] in exe.names[u]
        assert vt.compare(b,exe.body(u),o["relocations"])["relocation_qualified"]
        pieces[u] = o,b
        manifest.append(dict(address=u,compiler_sha256=vt.digest(b),linked_sha256=vt.digest(exe.body(u)),**o))
    assert set(roles)==set(pieces)
    local = {name:v for name,v,_,_ in SITES+RELATED}
    for name,pos,kind in EDGES:
        caller = pieces[local[name]][0]
        callee = pieces[local[kind]][0]
        ref, = [r for r in caller["relocations"] if r["offset"]==pos]
        assert ref["kind"]==4 and ref["addend"]==-4
        assert ref["symbol"].removeprefix(".text.")==callee["symbol"]
        if name in ("h2_drop","io_result","dwo_result"):
            assert caller["object"]==callee["object"]
    data = references(exe,local,0x380e18,0x380a18)
    return exe,pieces,dict(executable_sha256=exe.sha,objects=manifest,references=data)


def collect(args):
    http.build(args)
    exe,objects,meta = compiler(args.target_dir/"normal")
    target = vt.Image(Path("artifacts/node/115/hl-node"),vt.TARGET)
    addresses = {name:u for name,_,u,_ in SITES+RELATED}
    data = references(target,addresses,0x645b3f0,0x6440b48)
    assert data["description"]==meta["references"]["description"]
    assert data["type_id"]!=meta["references"]["type_id"]
    print("H2 Error type_id mismatch retained",meta["references"]["type_id"],data["type_id"])
    neighbors = {}
    for role,v,u,hint in RELATED:
        o,b = objects[v]
        f = vt.bare(o["relocations"])
        t = target.body(u)
        q = vt.compare(b,t,f)
        assert q["relocation_qualified"]
        neighbors[role] = dict(start=u,end=target.frames[u],source_sha256=vt.digest(b),
                               target_sha256=vt.digest(t),comparison=q,relocations=f)
        print("support",hex(u),role,q["raw_equal_bytes"],"of",len(t))
    # Deliberately retain the adjacent Hyper error cleanup as a negative.
    prior = target.body(0x2e85420)
    other = exe.body(0x218750)
    assert len(prior)==len(other)==179 and prior[:14]!=other[:14]
    negative = dict(target_sha256=vt.digest(prior),local_sha256=vt.digest(other),
                    raw_differences=vt.compare(other,prior,[])["raw_difference_offsets"])
    print("Rejected adjacent equal-size 179-byte cleanup")
    original,packed,rows,unique = bytearray(),bytearray(),[],set()
    for role,v,u,hint in SITES:
        o,code = objects[v]
        src = exe.body(v)
        dst = target.body(u)
        assert src==dst
        key = o["object_sha256"],o["section"]
        assert key not in unique
        unique.add(key)
        fields = vt.bare(o["relocations"])
        assert len(fields)==int(role in ("h2_drop","io_result","dwo_result"))
        before = vt.compare(code,dst,fields)
        check = vt.compare(src,dst,[])
        assert before["relocation_qualified"] and check["raw_equal"]
        assert before["raw_equal"]==bool(not fields)
        for i in range(len(src)):
            wrong = bytearray(src)
            wrong[i] ^= 1
            assert not vt.compare(wrong,dst,[])["raw_equal"]
        rows.append(dict(id=f"node115-tokio-http-raw-{u:x}",start=u,end=target.frames[u],role=role,
                         source_offset=len(packed),source_body_sha256=vt.digest(src),target_body_sha256=vt.digest(dst),
                         compiler_sha256=vt.digest(code),compiler_relocations=fields,unlinked=before,comparison=check))
        print(hex(u),role,before["raw_equal_bytes"],"compiler",len(src),"of",len(dst),"linked")
        original.extend(code)
        packed.extend(src)
    assert len(packed)==79 and len(unique)==7
    print("Rejected all 79 individual byte changes, including every linked field byte")
    print("Raw unlinked",sum(r["unlinked"]["raw_equal_bytes"] for r in rows),"of 79, raw linked 79 of 79")
    proof = dict(target_sha256=target.sha,bodies_sha256=vt.digest(packed),compiler_sha256=vt.digest(original),
                 records=rows,helpers=neighbors,references=data,edges=EDGES,negative=negative)
    return {"bodies.bin":bytes(packed),"unlinked.bin":bytes(original),"records.json":proof,"local.json":meta}


if __name__ == "__main__":
    main()
