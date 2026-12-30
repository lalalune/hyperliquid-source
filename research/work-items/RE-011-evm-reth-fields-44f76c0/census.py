"""RE-011 #3918. Reth115 Access list and byte field writers. MIT."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PARENT = HERE.parent / "RE-011-evm-reth-inner-44eeea0"
inner = runpy.run_path(str(PARENT / "census.py"))
tx = inner["tx"]
check = tx.check
WINDOW_PREFIX = "node115-evm-reth-fields-"
TARGETS = [(0x44F7BB0, "list_field", "access list"), (0x44F76C0, "input_field", "byte input")]
BINDINGS = dict(key=0x41C6110, newtype=0x41A3070, hextext=0x4592490, binary=0x4199E30,
                _Unwind_Resume=0x63F0A50, _rjem_sdallocx=0x64DF4A0)


def measure(image, out, source):
    dyn = tx.dynamic(image)
    result = dict(target_sha256=tx.v.TARGET_SHA, records=[],
                  slots={k: dyn[k] for k in ["0x64df4a0", "0x64ee178"]})
    payload = HERE.parent / "RE-011-evm-reth-payload-44ec9f0/census.json"
    writers = json.loads(payload.read_bytes())["records"]
    bodies = b""
    for start, name, label in TARGETS:
        elf, obj = compile_one(out, source, name)
        symbol, = [s.name for s in elf.get_section_by_name(".symtab").iter_symbols()
                   if name in s.name and s["st_info"]["type"] == "STT_FUNC"]
        c = tx.compare(image, start, obj)
        calls = {}
        for r in obj["relocations"]:
            check(r["width"] == 4 and r["addend"] == -4, "operand")
            if r["kind"] == 2:
                check("data" in r, "unresolved data")
                continue
            sym = r["object_symbol"]
            fn, = [k for k in BINDINGS if k == sym or f"wire{len(k)}{k}17h" in sym]
            check(c["symbol_to_target"][sym] == [hex(BINDINGS[fn])], "binding")
            if fn == "_rjem_sdallocx":
                opcode = b"\xff\x15"
                check(r["kind"] == 9, "allocator GOT")
            else:
                opcode = b"\xe9" if fn in ("binary", "newtype") else b"\xe8"
                check(r["kind"] == 4, "PLT32")
            site = start + r["offset"] - len(opcode)
            check(image.read(site, len(opcode)) == opcode, "branch kind")
            calls[hex(site)] = fn
        access = name == "list_field"
        expected = (["key", "newtype"] if access else
                    ["key", "hextext", "key", "binary", "_rjem_sdallocx", "_rjem_sdallocx", "_Unwind_Resume"])
        check(list(calls.values()) == expected, "call order")
        check([bytes.fromhex(b).decode() for _, b in c["data_literals"]] ==
              (["accessList", "AccessList"] if access else []), "key names")
        callers = tx.v.callers(image, start)
        incoming = [site for w in writers for site, role in w["calls"].items()
                    if role == ("if_access_list" if access else "kf_bytes")]
        check(len(incoming) == (1 if access else 2) and set(incoming) <= set(callers), "payload xrefs")
        f = image.extent(start)
        body = bytes.fromhex(obj["hex"])
        result["records"].append(dict(
            start=start, end=f["end"], symbol=symbol, label=label, source_offset=len(bodies),
            length=len(body), source_body_sha256=tx.sha(body), comparison=c,
            relocations=obj["relocations"], unwind=tx.unwind(elf, symbol, image, f),
            payload_calls=incoming, callers=callers, calls=calls,
            helpers={k: image.extent(BINDINGS[k]) for k in sorted(set(expected)) if not k.startswith("_")}))
        bodies += body
    return result, bodies


def compile_one(out, source, name):
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        return inner["compile_writer"](out, Path(tmp), source, name)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence = path + "/census.json"
    source = path + "/bodies.bin"
    windows = []
    for i, r in enumerate(records):
        if r["start"] != 0x44F76C0:
            continue
        window = dict(id=WINDOW_PREFIX + format(r["start"], "x"), component="evm", target="node115",
                  label=f"Reth115 {r['label']} MessagePack field writer ({hex(r['start'])})",
                  start=r["start"], end=r["end"], target_body_sha256=r["comparison"]["target"]["sha256"],
                  source=dict(path=source, encoding="binary", offset=r["source_offset"], length=r["length"],
                              body_sha256=r["source_body_sha256"]),
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Full #115 FDE, direct caller xrefs, rustc 1.95.0 ThinLTO STT_FUNC, CFI and literals",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        if r["start"] == 0x44F76C0:
            window.update(component="foundation", dependency="vendored-crates")
        windows.append(window)
    return dict(windows=windows, evidence_sha256={evidence: census_sha, source: bodies_sha})


def register():
    import register_census_delta
    register_census_delta.register(HERE)
    index = ROOT / "research/byte-windows.json"
    doc = json.loads(index.read_bytes())
    rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    check(len(rows) == 1, "registered byte field")
    for row in rows:
        doc["windows"].remove(row)
        filename = "dep-vendored-crates-06.json" if "dependency" in row else "fp-evm.json"
        shard = ROOT / "research/byte-windows" / filename
        data = json.loads(shard.read_bytes())
        data["windows"].append(row)
        save(shard, data)
    save(index, doc)


def save(path, data):
    style = dict(indent=2) if path.read_bytes().startswith(b"{\n") else dict(separators=(",", ":"))
    path.write_text(json.dumps(data, **style) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = tx.v.Image(tx.v.TARGET.read_bytes())
    print("RE-011 #3918 node #115", tx.v.TARGET_SHA)
    out = tx.build()
    manifest = HERE.parent / "RE-011-node115-bridge-identity-batch-13/Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-j5",
                    "--manifest-path", manifest, "--target-dir", out.parent / "rmp",
                    "-p", "rmp", "-p", "rmp-serde"], check=True)
    source = (HERE / "wire.rs").read_text(encoding="utf-8")
    result, body = measure(image, out, source)
    check(measure(image, out, source) == (result, body), "rebuild")
    for r in result["records"]:
        c = r["comparison"]
        print("Two builds", hex(r["start"]), hex(r["end"]), c["raw_equal_bytes"], "/", r["length"],
              "raw equal, masked", c["masked_bytes"], "unmasked differences", c["unmasked_unequal_offsets"])
        print("caller", r["callers"], "calls", r["calls"])
        print("literals", c["data_literals"])
        pos = r["source_offset"]
        tx.controls(image, r, body[pos:pos+r["length"]])
    print("slots", result["slots"])
    _, wrong = compile_one(out, source.replace('"AccessList"', '"AccessLost"'), "list_field")
    c = tx.q.compare(image, 0x44F7BB0, wrong)
    check(not c["unmasked_unequal_offsets"] and c["data_literals_unequal"] == 1, "newtype key control")
    print("reject AccessLost despite identical nonrelocation text")
    _, wrong = compile_one(out, source.replace("std::sync::atomic::AtomicPtr<()>", "usize"), "input_field")
    c = tx.q.compare(image, 0x44F76C0, wrong)
    check(c["unmasked_unequal_offsets"], "promoted slice control")
    print("reject plain word despite equal extent, differing unmasked bytes", len(c["unmasked_unequal_offsets"]))
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(result, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name + " drift")
        print(name, tx.sha(data))
    if args.register:
        register()
