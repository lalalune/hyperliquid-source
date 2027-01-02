"""Rebuild two embedded #115 request destructors and check their ownership and unwind edges."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess

def _strict_object_pairs_268_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent / "RE-015-i3921-info-api-service-drop-115"
spec = importlib.util.spec_from_file_location("service_drop", PARENT / "verify.py")
service = importlib.util.module_from_spec(spec)
spec.loader.exec_module(service)
poll, require, sha = service.poll, service.require, service.sha
# start: (end, method, suspended parent states, same-size Rust control, differing offsets)
DROPS = {
    0x29E9B80: (0x29E9C0A, "user_role", [32], {"votes": [7, 14, 18], "load_body": [7]}),
    0x29E9C80: (0x29E9D09, "auction", [25, 26], {"spot_meta": []}),
}
SYMBOLS = ["_rjem_sdallocx", "_rjem_sdallocx", "_Unwind_Resume"]
ADDRESSES = [0x64DF4A0, 0x64DF4A0, 0x63F0A50]


def destination(start, target, r):
    return start + r["offset"] + 4 + struct.unpack_from("<i", target, r["offset"])[0]


def witnesses(node):
    parent = json.loads((PARENT / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_268_0134)
    evidence = service.witnesses(node)
    service.check(parent, (PARENT / "bodies.bin").read_bytes(), node, evidence)
    row = parent["records"][0]
    code = node.read(service.START, service.END - service.START)
    edges = {}
    for start, (_, _, states, _) in DROPS.items():
        # Each embedded drop arm adds 0xd0, pops rbx and jumps to the child.
        at, = [r["offset"] - 9 for r, dest in zip(row["relocations"], row["destinations"]) if dest == start]
        require(code[at:at + 9] == bytes.fromhex("4881c7d00000005be9"), "tail jump")
        require([i for i, offset in enumerate(row["jumps"]) if offset == at] == states, "parent dispatch")
        edges[start] = evidence[0][start]
    pads = {f["start"]: poll.batch10.call_sites(node.read(f["lsda"], 256))
            for f in poll.batch10.eh_frame_records(node.data)[1] if f["start"] in DROPS}
    return edges, pads


def generate(node):
    directory = service.ROOT / "work/target/info-api-service-drop"
    poll.build(directory)
    functions = {}
    for path in sorted((directory / "release/deps").glob("mybin-*.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        for names, code, rows in poll.object_functions(raw):
            for method in ("user_role", "auction", "votes", "load_body", "spot_meta"):
                if re.fullmatch(poll.batch9.task(r"Service\.\." + method), names[0]):
                    require(method not in functions, "one section per method")
                    functions[method] = (raw, names[0], bytes(code),
                                         [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in rows])
    records, blob = [], b""
    for start, (end, method, states, variants) in DROPS.items():
        raw, name, body, relocs = functions[method]
        target = node.read(start, end - start)
        controls = {}
        for alt in variants:
            obj, symbol, other, fields = functions[alt]
            require(fields == relocs and poll.batch9.relocation_symbols(obj, symbol, {}) == SYMBOLS,
                    "same-extent control relocation shape")
            controls[alt] = dict(sha256=sha(other), comparison=poll.compare(other, target, fields))
        lsda = poll.batch10.Object(raw).section(".gcc_except_table." + name)[1]
        records.append(dict(id=f"node115-i3929-hse-{start:x}", start=start, end=end,
                            symbol=poll.batch9.numbered(name, {}), parent_states=states, source_offset=len(blob),
                            source_body_sha256=sha(body), target_sha256=sha(target), relocations=relocs,
                            relocation_symbols=poll.batch9.relocation_symbols(raw, name, {}),
                            destinations=[destination(start, target, r) for r in relocs],
                            call_sites=poll.batch10.call_sites(lsda), comparison=poll.compare(body, target, relocs),
                            variants=controls))
        blob += body
    return dict(work_item=HERE.name, component="info-api", target=service.TARGET, sources=service.sources(),
                rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                build=poll.BUILD, records=records), blob


def check(doc, blob, node, witness):
    edges, pads = witness
    require(doc["target"] == service.TARGET and doc["sources"] == service.sources(), "source or target digest")
    require([r["start"] for r in doc["records"]] == list(DROPS), "expected two drops")
    offset = 0
    for row in doc["records"]:
        start = row["start"]
        end, method, states, variants = DROPS[start]
        require(row["end"] == end == node.fdes[start] and row["source_offset"] == offset, "extent")
        require(row["symbol"] == edges[start] and row["parent_states"] == states, "parent binding")
        size = end - start
        body, target = blob[offset:offset + size], node.read(start, size)
        offset += size
        require(sha(body) == row["source_body_sha256"] and sha(target) == row["target_sha256"], "body digest")
        relocs = row["relocations"]
        require(relocs == [dict(offset=size - back, kind=kind, addend=-4, width=4)
                           for back, kind in [(63, 9), (12, 9), (4, 4)]], "relocation fields")
        result = poll.compare(body, target, relocs)
        require(result["relocation_qualified"] and result == row["comparison"], "comparison")
        linked = [destination(start, target, r) for r in relocs]
        require(row["relocation_symbols"] == SYMBOLS and linked == row["destinations"] == ADDRESSES, "callee map")
        require(row["call_sites"] == pads[start], "unwind edges")
        controls = row["variants"]
        for variant, differences in variants.items():
            require(controls[variant]["comparison"]["non_relocation_difference_offsets"] == differences, "variant")
        if method == "auction":
            require(controls["spot_meta"] == dict(sha256=sha(body), comparison=result), "same code, distinct edge")
    require(offset == len(blob), "unclaimed bytes")


def controls(doc, blob, node, witness):
    for label, change in (
        ("wrong parent state", lambda r: r.update(parent_states=[25])),
        ("wrong child symbol", lambda r: r.update(symbol=doc["records"][1]["symbol"])),
        ("callee alias", lambda r: r["relocation_symbols"].__setitem__(1, "_Unwind_Resume")),
        ("wrong allocator slot", lambda r: r["destinations"].__setitem__(0, 0x64DF508)),
        ("lost landing pad", lambda r: r["call_sites"][0].__setitem__(2, 0)),
        ("shifted mask", lambda r: r["relocations"][0].update(offset=76)),
        ("changed state field", None),
    ):
        bad, data = copy.deepcopy(doc), blob
        row = bad["records"][0]
        if change:
            change(row)
        else:
            data = blob[:7] + bytes([blob[7] ^ 1]) + blob[8:]
            row["source_body_sha256"] = sha(data[:138])
        try:
            check(bad, data, node, witness)
        except ValueError:
            print("rejected", label)
        else:
            raise AssertionError(label)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    node = poll.Node()
    witness = witnesses(node)
    print(HERE.name, poll.SHA)
    records, binary = HERE / "records.json", HERE / "bodies.bin"
    if args.generate or args.rebuild:
        rebuilt = generate(node)
        check(*rebuilt, node, witness)
        if args.generate:
            records.write_text(json.dumps(rebuilt[0], indent=2) + "\n")
            binary.write_bytes(rebuilt[1])
    doc, body = json.loads(records.read_text(), object_pairs_hook=_strict_object_pairs_268_0134), binary.read_bytes()
    check(doc, body, node, witness)
    if args.rebuild:
        require(rebuilt == (doc, body), "rebuild differs")
        print("rebuild identical", doc["rustc"])
    if args.self_test:
        controls(doc, body, node, witness)
    for row in doc["records"]:
        print(hex(row["start"]), row["symbol"], row["comparison"])
        for method, control in row["variants"].items():
            print("variant", method, "non-relocation differences", control["comparison"]["non_relocation_difference_offsets"])
    print("PASS 2 FDEs, 275 B, 251 raw-equal, 24 relocation bytes, 0 other differences")


if __name__ == "__main__":
    main()
