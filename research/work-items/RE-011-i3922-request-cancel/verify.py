"""Static #3922 request cancellation replay. MIT."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "exchange", HERE.parent / "RE-011-i3922-exchange-cancel/verify.py")
exchange = importlib.util.module_from_spec(spec)
spec.loader.exec_module(exchange)
polls = exchange.polls
require, digest = polls.require, polls.digest
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END, LSDA = 0x174F8E0, 0x174FCC4, 0x19D1F0
MAPS = exchange.MAPS
FIXED = {
    "Timeout$LT$core..pin..Pin": (4, 0x174F7F0),
    "http..method..Method": (4, 0x174DDF0),
    "btree..map..BTreeMap": (4, 0x16FCA20),
    "panic_in_cleanup": (9, 0x64DF4C0),
    "_Unwind_Resume": (4, 0x63F0A50),
    "_rjem_sdallocx": (9, 0x64DF4A0),
}


def rebuild():
    src = (HERE / "request.rs").read_text()
    deps = exchange.dependencies()
    model, offsets = exchange.build_model(src, deps, "request")
    body, rels, _ = model
    variants = {
        "allocator in crate root": src.replace("mod global {\n", "").replace("}\ntype Call", "type Call"),
        "short metadata": src.replace("[0u64; 3]", "[0u64; 2]"),
    }
    for label, other in variants.items():
        require(src != other, "stale source variant")
        (candidate, fields, _), _ = exchange.build(other, deps, "request")
        if len(candidate) == len(body):
            require([r["offset"] for r in fields] == [r["offset"] for r in rels], "variant masks")
            diff = polls.batch6.compare(candidate, body, rels)
            count = diff["non_relocation_bytes"] - diff["equal_non_relocation_bytes"]
            require(count > 0, "accepted " + label)
            print(f"rejected {label} ({count} non-relocation diffs)")
        else:
            print(f"rejected {label} ({len(candidate)} B)")
    return *model, offsets


def compare(body, target, rels, offsets):
    return exchange.compare(body, target, rels, offsets, start=START, end=END, count=22, fixed=FIXED)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--self-test", action="store_true", help="controls run in every mode")
    args = parser.parse_args()
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == SHA, "node digest")
    print(HERE.name, SHA)
    secs = polls.batch6.sections(raw)

    def read(va, size):
        sec, = [s for s in secs if s["address"] <= va and va + size <= s["address"] + s["size"]
                and s["type"] != 8 and s["address"]]
        off = sec["offset"] + va - sec["address"]
        return raw[off:off+size]

    fdes = {f["start"]: f for f in polls.batch6.eh_frame_records(raw, secs)[1]}
    require((fdes[START]["end"], fdes[START]["lsda"]) == (END, LSDA), "frame")
    for off, dest in MAPS.items():
        size = fdes[dest]["end"] - dest
        require(size == 938 and exchange.node_length_offset(read(dest, size)) == off, "target iterator")
    for call, dest in [(0x174A397, START), (0x174BCD0, START), (0x174F4F0, START),
                       (0x1749E7B, 0x174F7F0), (0x174B706, 0x174F7F0)]:
        opcode, delta = struct.unpack("<Bi", read(call, 5))
        require(opcode == (0xE9 if call == 0x174F4F0 else 0xE8) and call + 5 + delta == dest,
                "forwarder reference")
    rela = next(s for s in secs if s["name"] == ".rela.dyn")
    got = {a: d for a, k, d in struct.iter_unpack("<QQq", read(rela["address"], rela["size"]))
           if k == 8 and a in (0x64DF4C0, 0x64DF4A0)}
    require(got == {0x64DF4C0: 0x1680CAB, 0x64DF4A0: 0x635DE30}, "cleanup GOT")
    records, blob = HERE / "records.json", HERE / "bodies.bin"
    if args.rebuild or args.write:
        print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
        body, rels, sites, offsets = rebuild()
    else:
        row, = json.loads(records.read_text())["records"]
        body, rels = blob.read_bytes(), row["relocations"]
        sites, offsets = row["call_sites"], row["node_length_offsets"]
    require(sites == polls.call_sites(read(LSDA, 128), 0), "landing pads")
    target = read(START, END - START)
    result, edges = compare(body, target, rels, offsets)
    a, b = offsets
    for label, bad, layout in [
        ("opcode", bytes([body[0] ^ 1]) + body[1:], offsets),
        ("truncated extent", body[:-1], offsets),
        ("swapped iterator types", body, {a: offsets[b], b: offsets[a]}),
    ]:
        try:
            compare(bad, target, rels, layout)
        except ValueError:
            print("rejected", label)
            continue
        raise ValueError(f"accepted {label}")
    row = dict(start=START, end=END, size=len(body), source_offset=0, source_body_sha256=digest(body),
               target_body_sha256=digest(target), relocations=rels, destinations=edges,
               node_length_offsets=offsets, call_sites=sites, comparison=result)
    doc = dict(packet=HERE.name, component="evm-rpc", target_sha256=SHA, records=[row])
    if args.write:
        blob.write_bytes(body)
        records.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    require(doc == json.loads(records.read_text()) and body == blob.read_bytes(), "packet drift")
    print(f"PASS {START:#x}..{END:#x} {len(body)} B raw={result['raw_equal_bytes']} "
          f"non-reloc diffs=0 edges={len(rels)} destinations={len(edges)} LSDA rows={len(sites)}")


if __name__ == "__main__":
    main()
