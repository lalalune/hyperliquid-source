#!/usr/bin/env python3
"""Check the two outer rayon for_each bodies of node #115 against compiled Rust.

Flags as in RE-009-i3923-abci-dec24-lthash-tables/verify.py: --rebuild, --self-test, --write.
Nothing compiled here, and no captured binary, is ever executed.
"""
import argparse
import copy
import importlib.util
import json
import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("lthash_tables_base", HERE.parent / "RE-009-i3923-abci-dec24-lthash-tables/verify.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
need, sha, ROOT = base.need, base.sha, base.ROOT

REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/fp-abci-3923-dec24-rayon-outer-foreach.json"
SIZE = 393
# start, compiled copy, in_worker specialization that its join must reach
BODIES = [(0x5B34540, "first", 0x59EE3C0), (0x5B346D0, "second", 0x59EDD40)]
LABEL = ("rayon 1.10.0 ParallelIterator::for_each over a slice of 0x510-byte rows, bridge callback inlined; "
         "each row walks its map through 0x3ec0880")
# symbol part, start in #115 (None: the per-copy in_worker), text its registered label must hold
FUNCTIONS = [
    ("WORKER_THREAD_STATE", 0x5BBD780, "FnOnce9call_once"),
    ("15global_registry", 0x5BBC210, "global_registry"),
    ("8registry9in_worker", None, "in_worker"),
    ("24bridge_producer_consumer6helper", 0x3EC0880, "bridge_producer_consumer::helper"),
]


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def build(out):
    home = out / "cargo-home"
    home.mkdir(parents=True)
    env = {**os.environ, "CARGO_HOME": str(home), "CARGO_TARGET_DIR": str(out / "target"), "CARGO_INCREMENTAL": "0",
           "RUSTFLAGS": "-C save-temps -C symbol-mangling-version=v0"}
    env.setdefault("RUSTUP_HOME", subprocess.run(["rustup", "show", "home"], capture_output=True, text=True,
                                                check=True).stdout.strip())
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q", "--manifest-path",
                    str(HERE / "probe/Cargo.toml")], env=env, check=True, capture_output=True)
    need(not list(home.glob("registry/cache/*/*.crate")) and not list(home.glob("registry/src/*/*")), "registry used")
    result = {}
    for path in sorted((out / "target/release/deps").glob("outer_foreach-*.outer_foreach.*.rcgu.o")):
        with path.open("rb") as handle:
            elf = ELFFile(handle)
            symbols = elf.get_section_by_name(".symtab")
            names = {(s["st_shndx"], s["st_value"]): s.name for s in symbols.iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC"}
            for s in symbols.iter_symbols():
                found = re.search(r"ParallelIterator8for_eachNCNv.*?(5first|6second)", s.name)
                if s["st_info"]["type"] != "STT_FUNC" or not found or not isinstance(s["st_shndx"], int):
                    continue
                key = found[1][1:]
                need(key not in result, "duplicate body")
                section, begin, size = elf.get_section(s["st_shndx"]), s["st_value"], s["st_size"]
                rows = []
                for r in elf.get_section_by_name(".rela" + section.name).iter_relocations():
                    if begin <= r["r_offset"] < begin + size:
                        y = symbols.get_symbol(r["r_info_sym"])
                        name = names[y["st_shndx"], r["r_addend"] + 4] if y["st_info"]["type"] == "STT_SECTION" else y.name
                        rows.append({"offset": r["r_offset"] - begin, "width": 4, "kind": r["r_info_type"],
                                     "addend": r["r_addend"], "symbol": re.sub(r"\.llvm\.\d+$", "", name)})
                result[key] = {"code": section.data()[begin:begin + size], "relocations": rows}
    need(set(result) == {b[1] for b in BODIES}, "missing body")
    return result


def compare(node, windows, spec, body):
    start, key, worker = spec
    need(node.fde(start) == (start + SIZE, None), "FDE extent")
    target = node.read(start, SIZE)
    need(len(body["code"]) == SIZE, "object extent")
    relocations = [{k: r[k] for k in ("offset", "width", "kind", "addend")} for r in body["relocations"]]
    result = base.byte_progress.compare(body["code"], target, relocations)
    need(result["relocation_qualified"], "bytes differ outside relocations")
    links = []
    for row in body["relocations"]:
        at = row["offset"]
        need(body["code"][at:at + 4] == bytes(4) and row["addend"] == -4, "nonzero RELA field")
        reached = start + at + 4 + struct.unpack("<i", target[at:at + 4])[0]
        slot = None
        if row["kind"] == 9:
            slot = reached
            need(slot in node.dynamic, "GOT slot")
            reached = node.dynamic[slot]
        else:
            need(row["kind"] == 4, "relocation kind")
        matches = [f for f in FUNCTIONS if f[0] in row["symbol"].split("INvNt")[0] or f[0] in row["symbol"][:140]]
        need(len(matches) == 1, "symbol role")
        _, want, label = matches[0]
        need(reached == (want or worker), "destination")
        node.fde(reached)
        need(reached in windows and label in windows[reached]["label"], "registered callee")
        links.append({"offset": at, "symbol": row["symbol"], "function": reached, **({"slot": slot} if slot else {})})
    return target, relocations, result, links


def assemble(node, windows, bodies):
    raw, records, shard = b"", [], []
    for i, spec in enumerate(BODIES):
        start, key, _ = spec
        body = bodies[key]
        target, relocations, result, links = compare(node, windows, spec, body)
        offset, raw = len(raw), raw + body["code"]
        records.append({"start": start, "end": start + SIZE, "copy": key, "target_body_sha256": sha(target),
                        "source_offset": offset, "source_length": SIZE, "source_body_sha256": sha(body["code"]),
                        "relocations": relocations, "object_relocations": body["relocations"], "links": links,
                        "raw_equal_bytes": result["raw_equal_bytes"],
                        "equal_non_relocation_bytes": result["equal_non_relocation_bytes"],
                        "non_relocation_bytes": result["non_relocation_bytes"]})
        shard.append({"id": "node115-abci-3923-dec24-outer-foreach-%x" % start, "target": "node115",
                      "component": "exchange", "dependency": "vendored-crates", "label": LABEL,
                      "source_kind": "vendored-crate rebuild", "start": start, "end": start + SIZE,
                      "target_body_sha256": sha(target), "evidence": REL + "/records.json",
                      "boundary_basis": "Complete ELF FDE and STT_FUNC, resolved callees",
                      "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": offset, "length": SIZE,
                                 "body_sha256": sha(body["code"])},
                      "relocations": {"path": REL + "/records.json", "pointer": ["records", i, "relocations"]}})
    return raw, {"target_sha256": base.NODE_SHA, "records": records}, {"schema_version": 1, "windows": shard}


def stored():
    raw = (HERE / "bodies.bin").read_bytes()
    return {r["copy"]: {"code": raw[r["source_offset"]:r["source_offset"] + SIZE], "relocations": r["object_relocations"]}
            for r in json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_218_2334)["records"]}


def controls(node, windows, bodies):
    first = BODIES[0]
    masked = {i for r in bodies["first"]["relocations"] for i in range(r["offset"], r["offset"] + 4)}
    free = next(i for i in range(200, SIZE) if i not in masked)

    def rejects(name, reason, spec=first, change=lambda b: None):
        body = copy.deepcopy(bodies[spec[1]])
        change(body)
        try:
            compare(node, windows, spec, body)
        except ValueError as error:
            need(reason in str(error), "%s: wrong reason: %s" % (name, error))
            print("rejected:", name)
            return
        raise ValueError("control accepted: " + name)

    def flip(at):
        def change(body):
            code = bytearray(body["code"])
            code[at] ^= 1
            body["code"] = bytes(code)
        return change

    def rename(body):
        body["relocations"][0]["symbol"] = body["relocations"][1]["symbol"]

    rejects("one code bit", "bytes differ", change=flip(free))
    rejects("one bit of the row stride", "bytes differ", change=flip(0x7C))
    rejects("one relocated bit", "nonzero RELA", change=flip(bodies["first"]["relocations"][0]["offset"]))
    rejects("in_worker of the other copy", "destination", (first[0], "first", BODIES[1][2]))
    rejects("wrong callee symbol", "destination", change=rename)
    rejects("short body", "object extent", change=lambda b: b.update(code=b["code"][:-1]))
    rejects("shifted start", "not an FDE start", (first[0] + 1, *first[1:]))


def main():
    parser = argparse.ArgumentParser()
    for flag in ("--rebuild", "--self-test", "--write"):
        parser.add_argument(flag, action="store_true")
    args = parser.parse_args()
    node, windows = base.Node(), base.registry_labels()
    if args.write or args.rebuild:
        with tempfile.TemporaryDirectory() as one, tempfile.TemporaryDirectory() as two:
            first, second = build(Path(one) / "a"), build(Path(two) / "other-directory")
        need(first == second, "rebuild differs")
        print("two offline builds with empty CARGO_HOME are identical")
    if args.write:
        raw, doc, shard = assemble(node, windows, first)
        (HERE / "bodies.bin").write_bytes(raw)
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
        SHARD.write_text(json.dumps(shard, indent=1) + "\n")
    bodies = stored()
    need(not args.rebuild or first == bodies, "stored bodies differ from the rebuild")
    raw, doc, shard = assemble(node, windows, bodies)
    need(raw == (HERE / "bodies.bin").read_bytes() and doc == json.loads((HERE / "records.json").read_text()), "records")
    need(shard == json.loads(SHARD.read_text()), "shard")
    for r in doc["records"]:
        print("%#x..%#x %-6s %d/%d raw, %d/%d outside %d relocations" % (
            r["start"], r["end"], r["copy"], r["raw_equal_bytes"], SIZE, r["equal_non_relocation_bytes"],
            r["non_relocation_bytes"], len(r["relocations"])))
    if args.self_test:
        controls(node, windows, bodies)
    print("ok")


if __name__ == "__main__":
    main()
