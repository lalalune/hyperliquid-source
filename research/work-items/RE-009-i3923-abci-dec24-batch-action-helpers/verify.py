#!/usr/bin/env python3
"""Check the two parallel batch action helpers of node #115 against compiled Rust.

Flags as in RE-009-i3923-abci-dec24-lthash-tables/verify.py: --rebuild, --self-test, --write.
Nothing compiled here, and no captured binary, is ever executed.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import copy
import importlib.util
import json
import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "funding_marks_base", HERE.parent / "RE-009-i3923-abci-dec24-funding-mark-collect/verify.py")
marks = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(marks)
base = marks.base
need, sha, ROOT = base.need, base.sha, base.ROOT

REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/fp-abci-3923-dec24-batch-action-helpers.json"
SIZE = 2552
# start, compiled copy
BODIES = [(0x5B35F80, "first"), (0x5B3C230, "second")]
LABEL = ("rayon 1.10.0 bridge_producer_consumer::helper over the enumerated zip of batch actions and drained prior results "
         "(0x90-byte rows), action check closure inlined")
# Callees that differ between the twins. The two checks have no registered window here and are not claimed.
PER_COPY = {
    "first": {"check": 0x5921480, "in_worker": 0x59EEB70},
    "second": {"check": 0x5921E20, "in_worker": 0x59EE070},
}
DROP = r"^_RINvNt\w{0,20}4core3ptr13drop_in_place"
# symbol pattern, start in #115, text its registered label must hold
FUNCTIONS = [
    (r"^_RNvYNCNKNv.*WORKER_THREAD_STATE", 0x5BBD780, "FnOnce9call_once"),
    (r"^_RNvNt\w+rayon_core8registry15global_registry$", 0x5BBC210, "global_registry"),
    (r"^_RNvXs1_NtNt\w+5rayon4iter3zipINt\w+11ZipProducer\w+8split_at", 0x58601D0, "owned group split zip"),
    (r"^_RNvXs6_\w+14CollectReducer\w+13CollectResultNt\w+5batch7CheckedE+6reduce", 0x5ADFB30, "CollectReducer"),
    (DROP + r"Nt\w{0,20}5batch6StatusECs", 0x5B1B250, "status error destruction"),
    (DROP + r"INtNtNt\w{0,30}5rayon4iter9enumerate17EnumerateProducerINt", 0x5B1A720, "owned group drop zip"),
    (DROP + r"INtNtNt\w{0,30}5rayon4iter3zip11ZipProducerINt", 0x5B194D0, "owned group drop enumerate"),
    (DROP + r"INtNtNtNtB4_4iter8adapters3zip3ZipINt", 0x5B19220, "owned group drop map iterator"),
    # One body serves both twins in #115 although their closure types differ.
    (DROP + r"INtNtNtNtB4_4iter8adapters3map3MapINt", 0x5B1F380, "owned group drop zip iterator"),
    (DROP + r"INtNtNtNt\w{0,30}5rayon4iter7collect8consumer13CollectResultNt\w+5batch7CheckedE", 0x5B192D0, "owned group drop partial rows"),
    (r"9panicking9panic_fmt$", 0x1680E80, "9panicking9panic_fmt"),
    (r"9panicking16panic_in_cleanup$", 0x1680CAB, "panic_in_cleanup"),
    (r"9panicking5panic$", 0x1680E60, "9panicking5panic"),
    (r"panic_const24panic_const_add_overflow$", 0x1681DA0, "overflow"),
]


def _strict_object_pairs_223_0204(pairs):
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
           "RUSTFLAGS": "-C symbol-mangling-version=v0"}
    env.setdefault("RUSTUP_HOME", subprocess.run(["rustup", "show", "home"], capture_output=True, text=True,
                                                check=True).stdout.strip())
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "-q", "--lib", "--manifest-path",
                    str(HERE / "probe/Cargo.toml"), "--", "-C", "save-temps", "-C", "relocation-model=pie"],
                   env=env, check=True, capture_output=True)
    need(not list(home.glob("registry/cache/*/*.crate")) and not list(home.glob("registry/src/*/*")), "registry used")
    return extract(sorted((out / "target/release/deps").glob("batch_actions-*.rcgu.o")))


def extract(paths):
    result = {}
    with contextlib.ExitStack() as stack:
        objects = marks.Objects(paths, stack)
        for elf in objects.elves:
            symbols = elf.get_section_by_name(".symtab")
            functions = {(s["st_shndx"], s["st_value"]): s.name for s in symbols.iter_symbols()
                         if s["st_info"]["type"] == "STT_FUNC"}
            for s in symbols.iter_symbols():
                found = re.match(r"_RINvNvNtNt\w{0,40}plumbing24bridge_producer_consumer6helper"
                                 r"INtNt\w{0,8}9enumerate17EnumerateProducer\w*batch_actions(?:5(first)|6(second))7prepare00", s.name)
                if s["st_info"]["type"] != "STT_FUNC" or not isinstance(s["st_shndx"], int) or not found:
                    continue
                key = found[1] or found[2]
                need(key not in result, "duplicate body")
                section, begin, size = elf.get_section(s["st_shndx"]), s["st_value"], s["st_size"]
                rows = []
                for r in elf.get_section_by_name(".rela" + section.name).iter_relocations():
                    if not begin <= r["r_offset"] < begin + size:
                        continue
                    row = {"offset": r["r_offset"] - begin, "width": 4, "kind": r["r_info_type"], "addend": r["r_addend"]}
                    if row["kind"] == 2:
                        row["constant"] = objects.constant(elf, r, 4)
                    else:
                        y = symbols.get_symbol(r["r_info_sym"])
                        name = functions[y["st_shndx"], r["r_addend"] + 4] if y["st_info"]["type"] == "STT_SECTION" else y.name
                        row["symbol"] = re.sub(r"\.llvm\.\d+$", "", name)
                    rows.append(row)
                table = elf.get_section_by_name(".gcc_except_table." + s.name)
                need(table is not None, "exception table")
                result[key] = {"code": section.data()[begin:begin + size], "relocations": rows, "lsda": table.data()}
    need(set(result) == set(PER_COPY), "missing body")
    return result


def destination(node, windows, copy_name, row, value):
    if row["kind"] == 2:
        return {"at": value, **marks.constant(node, value, row["constant"])}
    symbol, out, reached = row["symbol"], {}, value
    if row["kind"] == 9:
        need(value in node.dynamic, "GOT slot")
        reached, out = node.dynamic[value], {"slot": value}
    else:
        need(row["kind"] == 4, "relocation kind")
    if symbol == "_Unwind_Resume":
        need(reached == base.UNWIND_PLT, "unwind stub")
        stub = node.read(reached, 6)
        slot = reached + 6 + struct.unpack("<i", stub[2:])[0]
        need(stub[:2] == b"\xff\x25" and node.imports.get(slot) == symbol, "unwind import")
        return {"plt": reached, "slot": slot, "import": symbol}
    twin = re.match(r"_RI?NvNt\w*?(?:batch_actions(?:5first|6second)5(check)|rayon_core8registry9(in_worker))", symbol)
    if twin:
        need(set(re.findall(r"batch_actions(?:5(?=first)|6(?=second))(first|second)(?:7prepare00|5check)", symbol)) == {copy_name}, "copy")
        need(reached == PER_COPY[copy_name][twin[1] or twin[2]], "destination")
        node.fde(reached)
        need(twin[1] or "in_worker" in windows[reached]["label"], "registered callee")
        return {"function": reached}
    matches = [f for f in FUNCTIONS if re.search(f[0], symbol)]
    need(len(matches) == 1, "symbol role: " + symbol)
    _, want, label = matches[0]
    need(reached == want, "destination")
    node.fde(reached)
    need(label in windows[reached]["label"], "registered callee")
    return {**out, "function": reached}


def compare(node, windows, spec, body):
    start, copy_name = spec
    end, lsda = node.fde(start)
    need(end == start + SIZE, "FDE extent")
    need(len(body["code"]) == SIZE, "object extent")
    target = node.read(start, SIZE)
    relocations = [{k: r[k] for k in ("offset", "width", "kind", "addend")} for r in body["relocations"]]
    result = base.byte_progress.compare(body["code"], target, relocations)
    need(result["relocation_qualified"], "bytes differ outside relocations")
    links = []
    for row in body["relocations"]:
        at = row["offset"]
        need(body["code"][at:at + 4] == bytes(4) and row["addend"] == -4, "nonzero RELA field")
        value = start + at + 4 + struct.unpack("<i", target[at:at + 4])[0]
        links.append({"offset": at, **destination(node, windows, copy_name, row, value)})
    need(node.read(lsda, len(body["lsda"])) == body["lsda"], "exception table")
    return target, relocations, result, links


def assemble(node, windows, bodies):
    raw, records, shard = b"", [], []
    for i, spec in enumerate(BODIES):
        start, copy_name = spec
        body = bodies[copy_name]
        target, relocations, result, links = compare(node, windows, spec, body)
        offset, raw = len(raw), raw + body["code"]
        records.append({"start": start, "end": start + SIZE, "copy": copy_name, "target_body_sha256": sha(target),
                        "source_offset": offset, "source_length": SIZE, "source_body_sha256": sha(body["code"]),
                        "relocations": relocations, "object_relocations": body["relocations"], "links": links,
                        "lsda": body["lsda"].hex(), "raw_equal_bytes": result["raw_equal_bytes"],
                        "equal_non_relocation_bytes": result["equal_non_relocation_bytes"],
                        "non_relocation_bytes": result["non_relocation_bytes"]})
        shard.append({"id": "node115-abci-3923-dec24-batch-actions-%x" % start, "target": "node115",
                      "component": "abci", "dependency": "vendored-crates", "label": LABEL,
                      "source_kind": "vendored-crate rebuild", "start": start, "end": start + SIZE,
                      "target_body_sha256": sha(target), "evidence": REL + "/records.json",
                      "boundary_basis": "Complete ELF FDE and STT_FUNC, exception table equal, resolved callees",
                      "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": offset, "length": SIZE,
                                 "body_sha256": sha(body["code"])},
                      "relocations": {"path": REL + "/records.json", "pointer": ["records", i, "relocations"]}})
    return raw, {"target_sha256": base.NODE_SHA, "records": records}, {"schema_version": 1, "windows": shard}


def stored():
    raw = (HERE / "bodies.bin").read_bytes()
    return {r["copy"]: {"code": raw[r["source_offset"]:r["source_offset"] + SIZE],
                        "relocations": r["object_relocations"], "lsda": bytes.fromhex(r["lsda"])}
            for r in json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_223_0204)["records"]}


def controls(node, windows, bodies):
    first, second = BODIES

    def rejects(name, reason, change=lambda b: None, spec=first):
        body = copy.deepcopy(bodies[spec[1]])
        change(body)
        try:
            compare(node, windows, spec, body)
        except ValueError as error:
            need(reason in str(error), "%s: wrong reason: %s" % (name, error))
            print("rejected:", name)
            return
        raise ValueError("control accepted: " + name)

    def flip(at, field="code"):
        def change(body):
            data = bytearray(body[field])
            data[at] ^= 1
            body[field] = bytes(data)
        return change

    def line(body):
        next(r for r in body["relocations"] if r["kind"] == 2 and r["constant"][0] == "location")["constant"][2] += 1

    def exchange(body):
        rows = [r for r in body["relocations"] if re.search(DROP + r"INt\w+iter8adapters3(zip3Zip|map3Map)", r.get("symbol", ""))]
        need(len(rows) == 2, "iterator drops")
        rows[0]["symbol"], rows[1]["symbol"] = rows[1]["symbol"], rows[0]["symbol"]

    def text(body):
        found = next(r for r in body["relocations"] if r["kind"] == 2 and r["constant"][0] == "text")["constant"]
        found[1] = "00" + found[1][2:]

    masked = {i for r in bodies["first"]["relocations"] for i in range(r["offset"], r["offset"] + 4)}
    rejects("one code bit", "bytes differ", flip(next(i for i in range(300, SIZE) if i not in masked)))
    rejects("one bit of the action stride", "bytes differ", flip(0x71))
    rejects("one bit of the row step", "bytes differ", flip(0x46E))
    rejects("one bit of the accepted tag", "bytes differ", flip(0x23F))
    rejects("one relocated bit", "nonzero RELA", flip(bodies["first"]["relocations"][0]["offset"]))
    rejects("one exception table bit", "exception table", flip(8, "lsda"))
    rejects("library Location line", "library Location", line)
    rejects("one panic text byte", "panic text", text)
    rejects("two iterator drops exchanged", "destination", exchange)
    rejects("callees of the first copy at its twin", "copy",
            lambda b: b.update(relocations=bodies["first"]["relocations"]), second)
    rejects("short body", "object extent", lambda b: b.update(code=b["code"][:-1]))
    rejects("shifted start", "not an FDE start", spec=(first[0] + 1, "first"))


def main():
    parser = argparse.ArgumentParser()
    for flag in ("--rebuild", "--self-test", "--write"):
        parser.add_argument(flag, action="store_true")
    args = parser.parse_args()
    node, windows = base.Node(), base.registry_labels()
    if args.write or args.rebuild:
        with tempfile.TemporaryDirectory() as one, tempfile.TemporaryDirectory() as two, ThreadPoolExecutor(2) as pool:
            first, second = pool.map(build, (Path(one) / "a", Path(two) / "other-directory"))
        need(first == second, "rebuild differs")
        print("two offline builds with empty CARGO_HOME are identical")
    if args.write:
        raw, doc, shard = assemble(node, windows, first)
        (HERE / "bodies.bin").write_bytes(raw)
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
        SHARD.write_text(json.dumps(shard, indent=1) + "\n")
    bodies = stored()
    if args.rebuild:
        # Symbol hashes follow the checkout path; code, tables and field layout do not.
        for spec in BODIES:
            body = first[spec[1]]
            need(all(body[k] == bodies[spec[1]][k] for k in ("code", "lsda")), "stored body differs from the rebuild")
            compare(node, windows, spec, body)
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
