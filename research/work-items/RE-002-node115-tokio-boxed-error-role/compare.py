"""Verify a boxed Error role in node #115 without crediting target-derived operands."""
import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import struct

import capstone

if not __debug__:
    raise RuntimeError("Run without -O")

HERE = Path(__file__).resolve().parent
WORK_ITEMS = Path("research/work-items")
PROBE = WORK_ITEMS / "RE-002-node115-tokio-error-vtables"
PINS = {
    "compare.py": "ec6678576e635266a696e61f50b971d788af380287a4912d7ca3d9714bc52936",
    "records.json": "57308b1bebc83690fe09861a12671222de749c902bd186fc440b37a797efe8fc",
    "harness/Cargo.toml": "559f3ff5c66d08232df75dec20fe0c3c779297edcec4819efda6ff338052c334",
    "harness/Cargo.lock": "d199ee6add9a70703c220a1f79852355e914d30c691824b83328500d907fe261",
    "harness/src/main.rs": "dfed48ab5170b72abf40d3432fb2177c3c9063dd8cc3591bb98c80dbc9afdda9",
}
for path, expected in PINS.items():
    assert sha256((PROBE/path).read_bytes()).hexdigest() == expected, path
spec = importlib.util.spec_from_file_location("boxed_error", PROBE/"compare.py")
vt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vt)


def build(root):
    assert not root.exists()
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    assert version == "rustc 1.95.0 (59807616e 2026-04-14)"
    shutil.copytree(PROBE/"harness", root/"src")
    env = dict(os.environ, CARGO_TARGET_DIR=str(root/"target"))
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                    "-j2", "--", "-C", "save-temps", "-C", "llvm-args=-inline-cold-callsite-threshold=225"],
                   cwd=root/"src", env=env, check=True)


def caller(target, base, drop):
    u = 0x2cc9e30
    code = target.body(u)
    assert len(code) == 422
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ops = {i.address-u: i for i in md.disasm(code, u)}
    loads = [p for p, i in ops.items() if i.mnemonic == "lea"
             and i.operands[1].mem.base == capstone.x86.X86_REG_RIP
             and i.address + i.size + i.operands[1].mem.disp == base]
    calls = [p for p, i in ops.items() if i.mnemonic == "call"
             and i.operands[0].type == capstone.CS_OP_IMM and i.operands[0].imm == drop]
    assert loads == [219, 331] and calls == [362, 389]
    assert all(ops[p+7].mnemonic == "mov" and ops[p+7].op_str == "qword ptr [rbx + 8], rax" for p in loads)
    return dict(start=u, end=u+len(code), body_sha256=vt.digest(code), loads=loads, calls=calls)


def inner_dispatch(image, formatter):
    body = image.body(formatter)
    assert body[56:59] == bytes.fromhex("4c8d05")
    base = formatter + 63 + struct.unpack_from("<i", body, 59)[0]
    assert image.read(image.dr, base, 24) == struct.pack("<QQQ", 0, 8, 8)
    assert base not in image.rel
    helper = image.rel[base+24]
    return dict(table=base, helper=helper, helper_sha256=vt.digest(image.body(helper)))


def historical(root, target, bundle):
    """Check the old unlinked, accepted and rejected candidates without modifying them."""
    folder = root/WORK_ITEMS
    tokio = folder/"RE-002-node115-tokio-peer-link"
    vendor = folder/"RE-002-i3929-vendor-peer-relocations"
    a = json.loads(vt.get(tokio/"linked-comparison.json",
                   "a1ba8df4b43d364cb6fa40ec62341d65c825a05732ca3dd5293e438692b1a33e"))["records"][62]
    b = json.loads(vt.get(vendor/"comparison.json",
                   "92a0a62f73a7d37223c2b43ebefc835de1ad0582d0196328566a76d518793fae"))["records"][416]
    assert a["start"] == 0x2c96e20 and b["start"] == 0x2cd3aa0
    origin = [(folder/"RE-002-node115-rust-tls-runtime-census/bodies.bin", 63403),
              (folder/"RE-002-node115-concrete-crates-wave17-census/bodies.bin", 8358)]
    old = [(tokio/"linked-code.bin", a["offset"]), (vendor/"placed.bin", b["source_offset"])]
    for previous, (path, p), (other, q), row in zip((a, b), origin, old, bundle, strict=True):
        n = row["length"]
        native = target.body(row["start"])
        raw = path.read_bytes()[p:p+n]
        revised = other.read_bytes()[q:q+n]
        assert vt.digest(raw) == previous["unlinked_sha256"] == row["source_body_sha256"]
        assert vt.digest(revised) == previous["sha256"]
        differences = [i for i in range(n) if revised[i] != native[i]]
        assert differences == previous.get("raw_difference_offsets", [])
        row.update(previous_id=previous["id"], source_size=n, previous_body_sha256=vt.digest(revised),
                   previous_difference_offsets=differences)
    p = b["rejected_offset"]
    rejected = (vendor/"rejected.bin").read_bytes()[p:p+177]
    assert vt.digest(rejected) == b["trial_sha256"]
    bad = [i for i in range(177) if rejected[i] != target.body(b["start"])[i]]
    assert bad == b["trial_difference_offsets"]
    assert b["peer"] == 0x14e2a80
    control = vt.observations(target.body(b["peer"]), b["peer"], target.ro, {20: b"State", 49: b"inner"})
    assert [item["address"] for item in control] == b["destinations"][:2]
    assert target.body(b["peer"])[56:59] == bytes.fromhex("4c8d05")
    assert (b["peer"]+63+struct.unpack_from("<i", target.body(b["peer"]), 59)[0]) == b["destinations"][2]
    return dict(start=b["peer"], labels=control, trial_sha256=vt.digest(rejected), trial_difference_offsets=bad)


def collect(root, prior):
    exe, local_table, methods = vt.analyze(root/"target", "hl_boxerror_probe", ("Axum",))["Axum"]
    labels = {20: b"Error", 49: b"inner"}
    local_inner = inner_dispatch(exe, methods[3]["local"])
    assert any("core..fmt..Debug" in n for n in exe.names[local_inner["helper"]])
    local_labels = vt.observations(methods[3]["linked"], methods[3]["local"], exe.ro, labels)
    for slot, size in ((0, 131), (3, 177)):
        assert len(methods[slot]["code"]) == size and "axum_core..error..Error" in methods[slot]["symbol"]
    target = vt.Image(Path("artifacts/node/115/hl-node"), vt.TARGET)
    base = 0x644e708
    slots = target.table(base, "Axum")
    assert slots[0] == 0x2c96e20 and slots[3] == 0x2cd3aa0 and target.rel[base+40] == 0x644e6e8
    assert set(slots) == set(methods)
    old, = [v for v in json.loads((PROBE/"records.json").read_bytes())["tables"] if v["family"] == "Axum"]
    shorter, = [r for r in old["neighbors"] if r["start"] == slots[0]]
    assert shorter["control"] == "different extent" and shorter["length"] == 100
    tdata, ldata = target.type_data(slots[7]), exe.type_data(methods[7]["local"])
    assert vt.digest(tdata) == old["target_type_sha256"] and tdata != ldata
    target_inner = inner_dispatch(target, slots[3])
    assert target_inner["table"] == 0x644efa0 and target_inner["helper"] == 0x2c7c080
    assert target.body(target_inner["helper"]) == exe.body(local_inner["helper"])
    assert len(target.body(target_inner["helper"])) == 16
    target_labels = vt.observations(target.body(slots[3]), slots[3], target.ro, labels)
    assert target_labels == old["labels"]
    provenance = dict(executable_sha256=exe.sha, local_table=local_table, local_labels=local_labels,
                      local_type_sha256=vt.digest(ldata), inner=local_inner, methods=[])
    rows, neighbors, packed = [], [], bytearray()
    for k in vt.ERROR:
        src, u = methods[k], slots[k]
        code, linked, fields = src["code"], src["linked"], src["relocations"]
        native = target.body(u)
        assert len(native) == len(code) == len(linked)
        result, local = [vt.compare(raw, native, fields) for raw in (code, linked)]
        assert result["relocation_qualified"] and local["relocation_qualified"]
        provenance["methods"].append(dict(slot=k, local=src["local"], object=src["object"],
            object_sha256=src["object_sha256"], local_body_sha256=vt.digest(linked),
            relocations=fields, comparison=local))
        row = dict(slot=k, start=u, end=target.frames[u], length=len(code), symbol=src["symbol"],
                   source_body_sha256=vt.digest(code), target_body_sha256=vt.digest(native),
                   relocations=vt.bare(fields), comparison=result)
        if k not in (0, 3):
            neighbors.append(row)
            continue
        assert not result["raw_equal"] and not local["raw_equal"]
        assert len(fields) == (3 if k == 0 else 6)
        vt.negative_controls(code, native, fields)
        assert target.rel.get(base + 8*(k+1)) != u
        row.update(role="drop" if k == 0 else "Debug", source_offset=len(packed))
        rows.append(row)
        packed.extend(code)
        print(hex(u), row["role"], len(code), "object", result["raw_equal_bytes"],
              "local", local["raw_equal_bytes"], "unresolved", [r["offset"] for r in fields])
    prior_peer = historical(prior, target, rows)
    caller_record = caller(target, base, slots[0])
    print("The earlier State/inner trial differs at", prior_peer["trial_difference_offsets"])
    print("Earlier drop extent", shorter["length"], "target", len(target.body(slots[0])))
    print("TypeId mismatch", vt.digest(tdata), vt.digest(ldata))
    print("Rejected 272 non-relocation byte flips and 9 omitted fields")
    result = dict(target_sha256=vt.TARGET, bodies_sha256=vt.digest(packed), target_table=base,
                  target_type_sha256=vt.digest(tdata), labels=target_labels, records=rows, neighbors=neighbors,
                  caller=caller_record, inner=target_inner, earlier_drop=shorter, rejected_peer=prior_peer)
    return {"bodies.bin": bytes(packed), "records.json": result, "local.json": provenance}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--prior-root", type=Path, default=Path.cwd())
    parser.add_argument("--strict-local", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    if args.build:
        build(root)
    for name, body in collect(root, args.prior_root).items():
        if not isinstance(body, bytes):
            body = (json.dumps(body, sort_keys=True, separators=(",", ":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir/name).write_bytes(body)
        elif name == "local.json":
            original = vt.get(HERE/name, "dc2c2e1bbbddb423b2b4a4e3880821a38cd97de57ac37e46b3af028331c74ac5")
            if args.strict_local:
                assert original == body
        else:
            assert (HERE/name).read_bytes() == body
        print(name, vt.digest(body))


if __name__ == "__main__":
    main()
