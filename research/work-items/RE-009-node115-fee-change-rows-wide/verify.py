#!/usr/bin/env python3
"""Check the second parallel fee change helper (0x5b3cdf0) of node #115 against compiled Rust.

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
SHARD = ROOT / "research/byte-windows/fees-change-rows-wide.json"
START, SIZE = 0x5B3CDF0, 1430
LABEL = ("rayon 1.10.0 bridge_producer_consumer::helper over IndexMap entries (0x60-byte buckets): "
         "users with a non-empty Vec of 0x98-byte fee changes, closure inlined; copy for the wider exchange state, fee updates 0x54c4510")
# symbol pattern, start in #115, text its registered label must hold
DROP = r"^_RINvNt\w+drop_in_place"
FUNCTIONS = [
    (r"^_RNvCs\w+_15fee_change_rows7changes$", 0x54C4510, "Fee updates of a user"),
    (r"^_RINvNtCs\w+rayon_core8registry9in_worker\w+15fee_change_rows5Value", 0x59EEC50, "in_worker"),
    (r"^_RNvYNCNKNv.*WORKER_THREAD_STATE", 0x5BBD780, "FnOnce9call_once"),
    (r"^_RNvNt\w+rayon_core8registry15global_registry$", 0x5BBC210, "global_registry"),
    (r"^_RNvMs3_\w+RawVecTNt\w+4fees4User\w+Change\w+8grow_one", 0x5962540, "grow_one"),
    (r"^_RNvXs7_\w+linked_list\w+4fees4User\w+Drop4drop", 0x567A600, "LinkedList drop"),
    (DROP + r"INtNtNt\w+13ListVecFolderTNt\w+4fees4User", 0x5B12D90, "drop_in_place"),
    (DROP + r"INtNtNt\w+11linked_list4NodeINt\w+4fees4User", 0x562AFB0, "drop_in_place"),
    (r"^_rjem_sdallocx$", 0x635DE30, "_rjem_sdallocx"),
    (r"^_rjem_malloc$", 0x6355830, "_rjem_mal"),
    (r"9panicking9panic_fmt$", 0x1680E80, "9panicking9panic_fmt"),
    (r"9panicking16panic_in_cleanup$", 0x1680CAB, "panic_in_cleanup"),
    (r"18handle_alloc_error$", 0x141E251, "handle_alloc_error"),
]


def _strict_object_pairs_215_2204(pairs):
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
    return extract(sorted((out / "target/release/deps").glob("fee_change_rows-*.rcgu.o")))


def extract(paths):
    result = None
    with contextlib.ExitStack() as stack:
        objects = marks.Objects(paths, stack)
        for elf in objects.elves:
            symbols = elf.get_section_by_name(".symtab")
            functions = {(s["st_shndx"], s["st_value"]): s.name for s in symbols.iter_symbols()
                         if s["st_info"]["type"] == "STT_FUNC"}
            for s in symbols.iter_symbols():
                found = re.match(r"_RINvNvNtNt\w{0,40}plumbing24bridge_producer_consumer6helper\w*?"
                                 r"15fee_change_rows5Value\w*ListVecConsumer", s.name)
                if s["st_info"]["type"] != "STT_FUNC" or not isinstance(s["st_shndx"], int) or not found:
                    continue
                need(result is None, "duplicate body")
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
                result = {"code": section.data()[begin:begin + size], "relocations": rows, "lsda": table.data()}
    need(result is not None, "missing body")
    return result


def destination(node, windows, row, value):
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
    matches = [f for f in FUNCTIONS if re.search(f[0], symbol)]
    need(len(matches) == 1, "symbol role: " + symbol)
    _, want, label = matches[0]
    need(reached == want, "destination")
    node.fde(reached)
    need(label in windows[reached]["label"], "registered callee")
    return {**out, "function": reached}


def compare(node, windows, body, start=START):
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
        links.append({"offset": at, **destination(node, windows, row, value)})
    need(node.read(lsda, len(body["lsda"])) == body["lsda"], "exception table")
    return target, relocations, result, links


def assemble(node, windows, body):
    target, relocations, result, links = compare(node, windows, body)
    record = {"start": START, "end": START + SIZE, "target_body_sha256": sha(target),
              "source_offset": 0, "source_length": SIZE, "source_body_sha256": sha(body["code"]),
              "relocations": relocations, "object_relocations": body["relocations"], "links": links,
              "lsda": body["lsda"].hex(), "raw_equal_bytes": result["raw_equal_bytes"],
              "equal_non_relocation_bytes": result["equal_non_relocation_bytes"],
              "non_relocation_bytes": result["non_relocation_bytes"]}
    window = {"id": "node115-fees-change-rows-wide-%x" % START, "target": "node115",
              "component": "fees", "dependency": "vendored-crates", "label": LABEL,
              "source_kind": "vendored-crate rebuild", "start": START, "end": START + SIZE,
              "target_body_sha256": sha(target), "evidence": REL + "/records.json",
              "boundary_basis": "Complete ELF FDE and STT_FUNC, exception table equal, resolved callees",
              "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": 0, "length": SIZE,
                         "body_sha256": sha(body["code"])},
              "relocations": {"path": REL + "/records.json", "pointer": ["records", 0, "relocations"]}}
    return body["code"], {"target_sha256": base.NODE_SHA, "records": [record]}, {"schema_version": 1, "windows": [window]}


def stored():
    record = json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_215_2204)["records"][0]
    return {"code": (HERE / "bodies.bin").read_bytes(), "relocations": record["object_relocations"],
            "lsda": bytes.fromhex(record["lsda"])}


def controls(node, windows, original):
    def rejects(name, reason, change=lambda b: None, start=START):
        body = copy.deepcopy(original)
        change(body)
        try:
            compare(node, windows, body, start)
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

    def text(body):
        found = next(r for r in body["relocations"] if r["kind"] == 2 and r["constant"][0] == "text")["constant"]
        found[1] = "%02x" % (int(found[1][:2], 16) ^ 1) + found[1][2:]

    def rename(old, new):
        def change(body):
            next(r for r in body["relocations"] if old in r.get("symbol", ""))["symbol"] = new
        return change

    def swap(body):
        folder, node_drop = (next(r for r in body["relocations"] if text in r.get("symbol", ""))
                             for text in ("13ListVecFolder", "linked_list4Node"))
        folder["symbol"], node_drop["symbol"] = node_drop["symbol"], folder["symbol"]

    masked = {i for r in original["relocations"] for i in range(r["offset"], r["offset"] + 4)}
    rejects("one code bit", "bytes differ", flip(next(i for i in range(300, SIZE) if i not in masked)))
    rejects("one bit of the bucket stride", "bytes differ", flip(0xD8))
    rejects("one bit of the change size", "bytes differ", flip(0x1E8))
    rejects("one relocated bit", "nonzero RELA", flip(original["relocations"][0]["offset"]))
    rejects("one exception table bit", "exception table", flip(8, "lsda"))
    rejects("library Location line", "library Location", line)
    rejects("one panic text bit", "panic text", text)
    rejects("wrong allocator symbol", "destination", rename("_rjem_malloc", "_rjem_sdallocx"))
    rejects("two cleanups exchanged", "destination", swap)
    rejects("unknown callee", "symbol role", rename("15fee_change_rows7changes", "elsewhere"))
    rejects("short body", "object extent", lambda b: b.update(code=b["code"][:-1]))
    rejects("shifted start", "not an FDE start", start=START + 1)
    rejects("body at another helper", "FDE extent", start=0x5B36980)
    rejects("first copy of the helper", "destination", start=0x5B359E0)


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
    body = stored()
    if args.rebuild:
        # Symbol hashes follow the checkout path; code, tables and field layout do not.
        need(all(first[k] == body[k] for k in ("code", "lsda")), "stored body differs from the rebuild")
        compare(node, windows, first)
    raw, doc, shard = assemble(node, windows, body)
    need(raw == (HERE / "bodies.bin").read_bytes() and doc == json.loads((HERE / "records.json").read_text()), "records")
    need(shard == json.loads(SHARD.read_text()), "shard")
    for r in doc["records"]:
        print("%#x..%#x %d/%d raw, %d/%d outside %d relocations" % (
            r["start"], r["end"], r["raw_equal_bytes"], SIZE, r["equal_non_relocation_bytes"],
            r["non_relocation_bytes"], len(r["relocations"])))
    if args.self_test:
        controls(node, windows, body)
    print("ok")


if __name__ == "__main__":
    main()
