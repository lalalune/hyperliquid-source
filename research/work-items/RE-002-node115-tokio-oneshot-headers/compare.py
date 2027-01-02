"""RE-002 #3929. Distinguish Hyper HeaderMap oneshot cleanup copies on Linux x86-64 node #115."""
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
    if not (sha256(path.read_bytes()).hexdigest() == digest):
        raise AssertionError(path)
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
            original = vt.get(HERE/name, "57b729029ca7a35f54a7895ec176ff7d6556a9595b74afa45cde16336aee80ae")
            if args.strict_local:
                if not (original == content):
                    raise AssertionError()
        else:
            if not ((HERE/name).read_bytes() == content):
                raise AssertionError(name)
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
        if not (not args.target_dir.exists()):
            raise AssertionError()
        version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
        if not (version == "rustc 1.95.0 (59807616e 2026-04-14)"):
            raise AssertionError()
    output(args, collect(args))


body = module("body", ITEMS/"RE-002-node115-tokio-hyper-body-wake/compare.py",
              "bdbe0bf301e15cbf4a7a1ee08d25eea27f3a6b062d2edaa4e24e7b66dda2e391")
stream = module("stream", ITEMS/"RE-002-node115-tokio-recv-stream/compare.py",
                "e64346b4875c43c694cf336044a15fbd3e23056a18ebc0d64ce17e8a73e4bffe")


def edges(image, u, path):
    code = image.body(u)
    if not (len(code)==187):
        raise AssertionError()
    a,b,c,d = [field(code,u,p) for p in (143,169,177,183)]
    if not (a==b and c==stream.unwind(path)):
        raise AssertionError()
    p=image.rel[d]
    if not (len(image.body(p))==20):
        raise AssertionError()
    if not (image.read(image.ro,field(image.body(p),p,7),36)==b"panic in a destructor during cleanup"):
        raise AssertionError()
    return image.rel[a],p


def collect(args):
    original = body.collect(args)["records.json"]["records"][0]
    control = original["callees"][316]
    if not (control["address"]==0x2e89f50 and control["target_size"]==196 and control["local_size"]==187):
        raise AssertionError()
    path = args.target_dir/"target/release/hl_body_probe"
    exe,v,_,_,_ = body.inspect(args.target_dir)
    w = field(exe.body(v),v,316)
    if not (w==field(exe.body(v),v,482)):
        raise AssertionError()
    local_receiver = field(exe.body(v),v,396)
    if not (len(exe.body(local_receiver))==90):
        raise AssertionError()
    if not (any("mpsc..Receiver" in s for s in exe.names[local_receiver])):
        raise AssertionError()
    arc,panic = edges(exe,w,path)
    if not (len(exe.body(arc))==490):
        raise AssertionError()
    names = {name:role for addr,role in ((w,"oneshot"),(arc,"arc"),(panic,"panic")) for name in exe.names[addr]}
    if not (any("ptr91drop_in_place$LT$futures_channel..oneshot..Receiver$LT$http..header..map..HeaderMap" in s
               for s in exe.names[w])):
        raise AssertionError()
    release = path.parent
    base, = [p.name for p in (release/"deps").glob("hl_body_probe-????????????????")
             if vt.digest(p.read_bytes())==exe.sha]
    objects = vt.objects((release/"deps").glob(base+".*.rcgu.o"),names.get)
    if not (len(objects)==3):
        raise AssertionError()
    by = {}
    for obj,raw in objects:
        loc = {"oneshot":w,"arc":arc,"panic":panic}[obj["family"]]
        if not (obj["symbol"] in exe.names[loc]):
            raise AssertionError()
        if not (vt.compare(raw,exe.body(loc),obj["relocations"])["relocation_qualified"]):
            raise AssertionError()
        by[obj["family"]] = obj,raw
    obj,raw = by["oneshot"]
    fields = vt.bare(obj["relocations"])
    if not ([(x["offset"],x["kind"]) for x in fields]==[(143,9),(169,9),(177,4),(183,9)]):
        raise AssertionError()
    if not ([x["symbol"] for x in obj["relocations"]]==[
        by["arc"][0]["symbol"],by["arc"][0]["symbol"],"_Unwind_Resume",by["panic"][0]["symbol"]]):
        raise AssertionError()
    node = Path("artifacts/node/115/hl-node")
    target = vt.Image(node,vt.TARGET)
    u = 0x2e71fd0
    native = target.body(u)
    a,p = edges(target,u,node)
    if not (a==0x2e6f390 and len(target.body(a))==490):
        raise AssertionError()
    old,old_panic=edges(target,0x174f360,node)
    if not (old_panic==p and old==0x2e8a1b0 and len(target.body(old))==204):
        raise AssertionError()
    if not (vt.compare(raw,target.body(0x174f360),fields)["relocation_qualified"]):
        raise AssertionError()
    audit = args.input_root/ITEMS/"RE-001-node115-foundation-fde-twins/rule-h-component-before.json"
    withdrawn = json.loads(vt.get(audit,"98a119a47fde32dc5ea3fa4eb06394c492c330c2b8b5a8ca998d43818e71b520"))
    alias, = [r for r in withdrawn["retired"] if r["canonical"]=="node115-fp-i3922-forwarder-drop-174f360"]
    if not (int(alias["start"],16)==u and len(alias["differing_sites"])==2):
        raise AssertionError()
    caller = 0x2e73410
    pair = 0x2e71830
    if not (field(target.body(caller),caller,403)==u and field(target.body(caller),caller,436)==pair):
        raise AssertionError()
    channels = json.loads(vt.get(ITEMS/"RE-002-node115-tokio-channel-pairs/records.json",
                                "342df6db4295796bc208e69e07a903194028728fd4d7c5f609735c5da7f75513"))
    previous, = [r for r in channels["records"] if r["start"]==pair]
    if not (previous["compiler_family"]=="result" and previous["target_body_sha256"]==vt.digest(target.body(pair))):
        raise AssertionError()
    check = vt.compare(raw,native,fields)
    linked = vt.compare(exe.body(w),native,fields)
    if not (all(q["relocation_qualified"] and not q["raw_equal"] for q in (check,linked))):
        raise AssertionError()
    vt.negative_controls(raw,native,fields)
    helpers = {}
    for role,addr in (("arc",a),("panic",p)):
        obj,b = by[role]
        n = target.body(addr)
        q=vt.compare(b,n,obj["relocations"])
        if not (q["relocation_qualified"]):
            raise AssertionError()
        helpers[role]=dict(address=addr,comparison=q,source_sha256=vt.digest(b),target_sha256=vt.digest(n),
                           relocations=vt.bare(obj["relocations"]))
        print(role, hex(addr), q["raw_equal_bytes"], "of", len(n))
    print("187-byte HeaderMap receiver",hex(u), check["raw_equal_bytes"],"raw, linked",linked["raw_equal_bytes"])
    print("Rejected 171 literal mutations and four missing fields. Excluded 204-byte Arc and 196-byte wrapper.")
    record = dict(id="node115-tokio-oneshot-headers-2e71fd0",start=u,end=target.frames[u],source_offset=0,
                  source_body_sha256=vt.digest(raw),target_body_sha256=vt.digest(native),
                  relocations=fields,comparison=check,helpers=helpers,retired_alias=alias["id"],
                  caller=caller,receiver=pair)
    proof = dict(target_sha256=target.sha,bodies_sha256=vt.digest(raw),records=[record],prior_mismatch=control)
    local = dict(executable_sha256=exe.sha,wrapper=w,arc=arc,panic=panic,caller=v,receiver=local_receiver,
                 linked_sha256=vt.digest(exe.body(w)),linked_comparison=linked,objects=[o for o,b in objects])
    return {"bodies.bin":raw,"records.json":proof,"local.json":local}


if __name__ == "__main__":
    main()
