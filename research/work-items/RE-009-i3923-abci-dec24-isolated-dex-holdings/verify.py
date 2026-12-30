#!/usr/bin/env python3
"""Check the two parallel dex holdings helpers of node #115 against compiled Rust.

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
SHARD = ROOT / "research/byte-windows/fp-abci-3923-dec24-isolated-dex-holdings.json"
SIZE = 2694
# start, in_worker, the join closure it runs, the call in that closure that returns to the helper
CHAINS = {0x5B389B0: (0x59EE530, 0x59E1F70, 0x59E212D), 0x5B3AEA0: (0x59EE920, 0x59E3E90, 0x59E404D)}
LABEL = ("rayon 1.10.0 bridge_producer_consumer::helper over IndexMap entries (0x60-byte buckets): "
         "(user, Vec<(dex, net value)>) on dexes with isolated-only markets, closure inlined")
# Panic sites of our own files. The position in #115 is an observation, not a match.
SITES = {"l1/perp_meta.rs": ["l1/src/perp_meta.rs", 163, 38], "l1/asset/pdi.rs": ["l1/src/asset/pdi.rs", 32, 14]}
# symbol pattern, start in #115, text its registered label must hold
DROP = r"^_RINvNt\w+drop_in_place"
FUNCTIONS = [
    (r"^_RNvCs\w+_2l16amount$", 0x447C3B0, "user net value reader"),
    (r"^_RNvYNCNKNv.*WORKER_THREAD_STATE", 0x5BBD780, "FnOnce9call_once"),
    (r"^_RNvNt\w+rayon_core8registry15global_registry$", 0x5BBC210, "global_registry"),
    (r"^_RNvMs3_\w+RawVecTAhj14_INt\w+VecTjxE+8grow_one", 0x5962540, "grow_one"),
    (r"^_RINvNvMs2_\w+7raw_vec\w+RawVecInner\w+21do_reserve_and_handle", 0x5963A10, "RawVecInner"),
    (r"^_RNvXs7_\w+linked_list\w+VecTAhj14_\w+Drop4drop", 0x567A710, "LinkedList::drop"),
    (DROP + r"INtNtNt\w+13ListVecFolderTAhj14_", 0x5B17000, "drop_in_place"),
    (DROP + r"INtNtNt\w+11linked_list4NodeINt\w+VecTAhj14_", 0x562D9D0, "drop_in_place"),
    (r"^_rjem_sdallocx$", 0x635DE30, "_rjem_sdallocx"),
    (r"^_rjem_malloc$", 0x6355830, "_rjem_mal"),
    (r"9panicking9panic_fmt$", 0x1680E80, "9panicking9panic_fmt"),
    (r"9panicking16panic_in_cleanup$", 0x1680CAB, "panic_in_cleanup"),
    (r"18handle_alloc_error$", 0x141E251, "handle_alloc_error"),
    (r"7raw_vec12handle_error$", 0x141E264, "handle_error"),
    (r"6option13unwrap_failed$", 0x1680C10, "unwrap_failed"),
    (r"panic_const24panic_const_add_overflow$", 0x1681DA0, "overflow"),
    (r"panic_const24panic_const_mul_overflow$", 0x1681DC0, "panic_const_mul"),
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
    return extract(sorted((out / "target/release/deps").glob("dex_holdings-*.rcgu.o")))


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
                                 r"7Account\w*ListVecConsumer", s.name)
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


def site(node, value, want):
    """Location of a panic: the library's own must be equal, ours is mapped to the recorded one."""
    if want[0] != "location" or want[1] not in SITES:
        return marks.constant(node, value, want)
    need(value in node.dynamic, "Location pointer")
    length, line, column = struct.unpack("<QII", node.read(value + 8, 16))
    found = [node.read(node.dynamic[value], length).decode(), line, column]
    need(found == SITES[want[1]], "source file")
    return {"location": found, "ours": True}


def calls(node, start, target):
    """Offsets of E8 bytes in the FDE at start whose operand reaches target."""
    end, _ = node.fde(start)
    code = node.read(start, end - start)
    return [i for i in range(len(code) - 4) if code[i] == 0xE8
            and start + i + 5 + struct.unpack_from("<i", code, i + 1)[0] == target]


def chain(node, start):
    """in_worker of a twin runs one join closure, and that closure calls this twin and not the other."""
    worker, join, back = CHAINS[start]
    need(len(calls(node, worker, join)) == 1, "in_worker chain")
    need([join + i for i in calls(node, join, start)] == [back], "join chain")
    need(not any(calls(node, join, other) for other in CHAINS if other != start), "join chain of the twin")
    return {"in_worker": worker, "join": join, "call_back": back}


def destination(node, windows, start, row, value):
    if row["kind"] == 2:
        return {"at": value, **site(node, value, row["constant"])}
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
    if re.match(r"^_RINvNtCs\w+rayon_core8registry9in_worker\w+7Account", symbol):
        need(reached == CHAINS[start][0], "destination")
        node.fde(reached)
        need("in_worker" in windows[reached]["label"], "registered callee")
        return {"function": reached}
    matches = [f for f in FUNCTIONS if re.search(f[0], symbol)]
    need(len(matches) == 1, "symbol role: " + symbol)
    _, want, label = matches[0]
    need(reached == want, "destination")
    node.fde(reached)
    need(label in windows[reached]["label"], "registered callee")
    return {**out, "function": reached}


def compare(node, windows, body, start):
    need(start in CHAINS, "unknown helper")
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
        links.append({"offset": at, **destination(node, windows, start, row, value)})
    need(node.read(lsda, len(body["lsda"])) == body["lsda"], "exception table")
    return target, relocations, result, links


def assemble(node, windows, body):
    records, shard = [], []
    for i, start in enumerate(CHAINS):
        target, relocations, result, links = compare(node, windows, body, start)
        records.append({"start": start, "end": start + SIZE, "target_body_sha256": sha(target),
                        "source_offset": 0, "source_length": SIZE, "source_body_sha256": sha(body["code"]),
                        "chain": chain(node, start), "relocations": relocations,
                        "object_relocations": body["relocations"], "links": links,
                        "lsda": body["lsda"].hex(), "raw_equal_bytes": result["raw_equal_bytes"],
                        "equal_non_relocation_bytes": result["equal_non_relocation_bytes"],
                        "non_relocation_bytes": result["non_relocation_bytes"]})
        shard.append({"id": "node115-abci-3923-dec24-dex-holdings-%x" % start, "target": "node115",
                      "component": "exchange", "dependency": "vendored-crates", "label": LABEL,
                      "source_kind": "vendored-crate rebuild", "start": start, "end": start + SIZE,
                      "target_body_sha256": sha(target), "evidence": REL + "/records.json",
                      "boundary_basis": "Complete ELF FDE and STT_FUNC, exception table equal, resolved callees",
                      "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": 0, "length": SIZE,
                                 "body_sha256": sha(body["code"])},
                      "relocations": {"path": REL + "/records.json", "pointer": ["records", i, "relocations"]}})
    return body["code"], {"target_sha256": base.NODE_SHA, "records": records}, {"schema_version": 1, "windows": shard}


def stored():
    record = json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_215_2204)["records"][0]
    return {"code": (HERE / "bodies.bin").read_bytes(), "relocations": record["object_relocations"],
            "lsda": bytes.fromhex(record["lsda"])}


def controls(node, windows, original):
    def rejects(name, reason, change=lambda b: None, start=0x5B389B0):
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
        next(r for r in body["relocations"] if r["kind"] == 2 and r["constant"][0] == "location" and "rayon" in r["constant"][1])["constant"][2] += 1

    def exchange_sites(body):
        for r in body["relocations"]:
            if r["kind"] == 2 and r["constant"][1] in SITES:
                r["constant"][1] = next(name for name in SITES if name != r["constant"][1])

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
    rejects("one bit of the bucket stride", "bytes differ", flip(0xC2))
    rejects("one bit of the dex bound", "bytes differ", flip(0x1B0))
    rejects("one bit of a switch offset", "bytes differ", flip(0x127))
    rejects("one relocated bit", "nonzero RELA", flip(original["relocations"][0]["offset"]))
    rejects("one exception table bit", "exception table", flip(8, "lsda"))
    rejects("library Location line", "library Location", line)
    rejects("two source files exchanged", "source file", exchange_sites)
    rejects("one panic text bit", "panic text", text)
    rejects("wrong allocator symbol", "destination", rename("_rjem_malloc", "_rjem_sdallocx"))
    rejects("two cleanups exchanged", "destination", swap)
    rejects("unknown callee", "symbol role", rename("_2l16amount", "elsewhere"))
    rejects("short body", "object extent", lambda b: b.update(code=b["code"][:-1]))
    rejects("shifted start", "unknown helper", start=0x5B389B1)
    CHAINS[0x5B389B0], CHAINS[0x5B3AEA0] = CHAINS[0x5B3AEA0], CHAINS[0x5B389B0]
    try:
        rejects("in_worker of the twin", "destination")
        try:
            chain(node, 0x5B389B0)
        except ValueError as error:
            need("join chain" in str(error), "chain: wrong reason: %s" % error)
            print("rejected: call back to the twin")
        else:
            raise ValueError("control accepted: call back to the twin")
    finally:
        CHAINS[0x5B389B0], CHAINS[0x5B3AEA0] = CHAINS[0x5B3AEA0], CHAINS[0x5B389B0]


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
        for start in CHAINS:
            compare(node, windows, first, start)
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
