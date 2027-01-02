"""RE-002 #3929. Distinguish the Hyper 0.14.16 receiver cleanup on Linux x86-64 node #115."""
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
            original = vt.get(HERE/name, "24e32b1cef8f323b714b12f3de35b195dd338247bb5a79578ae864d5a8e6c2f4")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content, name
        print(name, vt.digest(content))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--negative-dir", required=True, type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--input-root", type=Path, default=Path.cwd())
    parser.add_argument("--strict-local", action="store_true")
    args = parser.parse_args()
    args.target_dir = args.target_dir.resolve()
    args.negative_dir = args.negative_dir.resolve()
    assert args.negative_dir != args.target_dir
    if args.build:
        assert not args.target_dir.exists()
        version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
        assert version == "rustc 1.95.0 (59807616e 2026-04-14)"
    output(args, collect(args))


bounded = module("bounded", ITEMS/"RE-002-node115-tokio-bounded-send/compare.py",
                 "6313aad95e8b81638ff5ef432a4de6e9ce21f03a2a1b094ab598b99fbdc0b951")


def classify(sym):
    if "ptr129drop_in_place$LT$futures_channel..mpsc..Receiver$LT$core..result..Result$LT$bytes..bytes..Bytes$C$hyper..error..Error" in sym:
        return "wrapper"
    if "futures_channel..mpsc..Receiver" in sym and "Drop$GT$4drop" in sym:
        return "drop"
    if "alloc4sync16Arc" in sym and "9drop_slow17" in sym:
        return "arc"
    return None


def descendants(exe, recv, arc, send):
    # These independent outbound paths converge on the same three cleanup helpers.
    paths = ((recv,531,859),(recv,549,859),(recv,668,859),(recv,648,840),(recv,689,904),(arc,68,859))
    common = {}
    for method, p, other in paths:
        address = field(exe.body(method), method, p)
        assert address == field(exe.body(send), send, other)
        assert len(exe.body(address)) == {859:220,840:85,904:82}[other]
        common[other] = address
    return common


def inspect(root, target):
    u = 0x2e893d0
    native = target.body(u)
    release = root/"release"
    exe = vt.Image(release/"hl_hf_probe")
    files = [p for p in sorted((release/"deps").glob("hl_hf_probe-*.rcgu.o"))
             if any(token in p.read_bytes() for token in (b"mpsc..Receiver", b"alloc4sync16Arc"))]
    objects = vt.objects(files, classify)
    by_symbol = {}
    for desc, code in objects:
        by_symbol.setdefault(desc["symbol"], []).append((desc, code))
    wrappers = [(o, b) for o, b in objects if o["family"] == "wrapper" and len(b) == 90]
    assert len(wrappers) == 16
    # Select a typed upstream emission before consulting any target operand.
    (source, code), = [(o, b) for o, b in wrappers
                       if ".hyper-" in o["object"] and "-cgu.03." in o["object"]]
    fields = vt.bare(source["relocations"])
    assert [f["offset"] for f in fields] == [8,38,72,80,86]
    assert [f["kind"] for f in fields] == [4,9,9,4,9]
    assert all(b == code and vt.bare(o["relocations"]) == fields for o, b in wrappers)
    send, = [v for v, names in exe.names.items() if any("BoundedSenderInner$LT$T$GT$8try_send17" in n for n in names)]
    target_recv = field(native, u, 8)
    target_arc = target.rel[field(native, u, 38)]
    assert field(native, u, 38) == field(native, u, 72)
    assert (target_recv, target_arc) == (0x2e99de0, 0x2e8a7e0)
    local = dict(executable_sha256=exe.sha, objects=[o for o, b in wrappers], matches=[], alternate=[])
    checked = {}
    for v, names in exe.names.items():
        if not any(classify(n) == "wrapper" for n in names):
            continue
        linked = exe.body(v)
        assert vt.compare(code, linked, fields)["relocation_qualified"]
        recv = field(linked, v, 8)
        arc = exe.rel[field(linked, v, 38)]
        assert field(linked, v, 38) == field(linked, v, 72)
        copies = [o for o, b in wrappers if o["symbol"] in names]
        assert copies
        obj = copies[0]
        assert all(item["relocations"] == obj["relocations"] for item in copies)
        assert obj["relocations"][1]["symbol"] == obj["relocations"][2]["symbol"]
        refs = {}
        for i, loc, role in ((0, recv, "drop"), (1, arc, "arc")):
            name = obj["relocations"][i]["symbol"].removeprefix(".text.")
            assert name in exe.names[loc]
            (child, body), = by_symbol[name]
            assert child["family"] == role
            assert vt.compare(body, exe.body(loc), child["relocations"])["relocation_qualified"]
            refs[role] = (child, body)
        copies_info = dict(address=v, name=obj["symbol"], drop=recv, arc=arc, linked_sha256=vt.digest(linked),
                           linked_comparison=vt.compare(linked, native, fields))
        assert copies_info["linked_comparison"]["relocation_qualified"] and not copies_info["linked_comparison"]["raw_equal"]
        extent = len(refs["drop"][1])
        if extent == 1357:
            assert all(".hl_hf_probe." in item["object"] for item in copies)
            local["alternate"].append(dict(**copies_info, drop_size=extent))
            continue
        assert extent == 735 and all(".hyper-" in item["object"] for item in copies)
        local["matches"].append(copies_info)
        for role, dest in (("drop",target_recv), ("arc",target_arc)):
            child, body = refs[role]
            method = target.body(dest)
            check = vt.compare(body, method, child["relocations"])
            assert check["relocation_qualified"]
            info = dict(address=dest, length=len(method), source_sha256=vt.digest(body),
                        target_sha256=vt.digest(method), comparison=check)
            assert checked.setdefault(role, info) == info
            local[role] = child
        local["shared"] = descendants(exe, recv, arc, send)
    assert source["symbol"] in {r["name"] for r in local["matches"]}
    assert len(local["matches"]) == 5 and len(local["alternate"]) == 11
    assert len({(r["drop"], r["arc"]) for r in local["matches"]}) == 1
    assert len({r["drop"] for r in local["matches"]+local["alternate"]}) == 2
    return code, fields, checked, local


def collect(args):
    bounded.prepare(args)
    target = vt.Image(Path("artifacts/node/115/hl-node"), vt.TARGET)
    u = 0x2e893d0
    native = target.body(u)
    code, fields, children, local = inspect(args.target_dir, target)
    other, rel, copies, alt = inspect(args.negative_dir, target)
    assert (code, fields, children) == (other, rel, copies)
    check = vt.compare(code, native, fields)
    assert check["raw_equal_bytes"] == 71 and check["relocation_qualified"] and not check["raw_equal"]
    vt.negative_controls(code, native, fields)

    body_packet = args.input_root/ITEMS/"RE-002-node115-tokio-hyper-body-wake"
    body, = json.loads(vt.get(body_packet/"records.json", "e2f5f52c4226d736b666797e049b95246b1e9139eb79eef8597c708867c97405"))["records"]
    caller = body["start"]
    raw = target.body(caller)
    assert vt.digest(raw) == body["target_body_sha256"]
    assert field(raw, caller, 396) == u
    assert field(raw, caller, 284) == field(native, u, 8)
    assert field(raw, caller, 307) == field(native, u, 38)
    shared = descendants(target, children["drop"]["address"], children["arc"]["address"], 0x2e98e70)
    previous = args.input_root/ITEMS/"RE-011-i3922-forwarder-response-drops"
    compiled = vt.get(previous/"bodies.bin", "cf6c61d8a154d0f3d3b051108fb15fb433e49bb08e5bbd8fe135fd009f57c96f")
    docs = json.loads(vt.get(previous/"records.json", "0d9b512d407f0dc6d90d8ac7872ac12bc3788579c2dd4dde8c25a25d9dbc013b"))
    owner, = [r for r in docs["records"] if r["start"] == 0x174d520]
    assert compiled[owner["source_offset"]:owner["source_offset"]+owner["size"]] == code
    excluded = []
    for a in (0x174d520,0x16a3d50,0x16b6ef0,0x16cbf70,0x16dae70,0x16f1630,0x172f900):
        candidate = target.body(a)
        dest = field(candidate, a, 8)
        assert (dest, len(target.body(dest))) == (0x1714e50, 1516)
        assert vt.compare(code, candidate, fields)["relocation_qualified"]
        excluded.append(dict(start=a, drop=dest, length=len(target.body(dest)), body_sha256=vt.digest(candidate)))
    print(hex(u), "Receiver cleanup 71 of 90 raw bytes, 70 literal bytes equal, five unresolved fields")
    for name, r in children.items():
        print(name, hex(r["address"]), r["comparison"]["raw_equal_bytes"], "raw of", r["length"])
    print("Five Hyper copies agree, eleven copies reach the 1357-byte variant. Both version pairs agree.")
    print("Seven forwarder controls reach the 1516-byte variant. Rejected 70 literal flips and five omitted fields.")
    record = dict(id="node115-tokio-hyper-receiver-2e893d0", start=u, end=target.frames[u], length=90,
                  source_offset=0, source_body_sha256=vt.digest(code), target_body_sha256=vt.digest(native),
                  comparison=check, relocations=fields, helpers=children, caller=caller, shared=shared)
    proof = dict(target_sha256=vt.TARGET, bodies_sha256=vt.digest(code), records=[record], other_contexts=excluded)
    return {"bodies.bin": code, "records.json": proof, "local.json": dict(new_lock=local, original_lock=alt)}


if __name__ == "__main__":
    main()
