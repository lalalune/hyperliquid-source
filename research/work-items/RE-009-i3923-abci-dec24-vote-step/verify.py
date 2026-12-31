#!/usr/bin/env python3
"""Check one step of the vote trackers of node #115 against compiled Rust.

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
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "funding_marks_base", HERE.parent / "RE-009-i3923-abci-dec24-funding-mark-collect/verify.py")
marks = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(marks)
base = marks.base
need, sha, ROOT = base.need, base.sha, base.ROOT

sys.path.insert(0, str(ROOT / "tools"))
from packet_files import compiler_shard  # noqa: E402

REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/fp-abci-3923-dec24-vote-step.json"
START, SIZE = 0x54CAE80, 1990
NAME = r"^vote_step$"  # RE-009-i3923-abci-dec25-vote-collector checks other functions of the same probe
PROBE, FEATURES = HERE / "probe", []  # RE-009-i3923-abci-dec25-vote-step-recording sets its own
VALIDATORS = b"\xb8\x0d\x00\x00"  # offset of the validators in the state
WINDOW_ID = "node115-abci-3923-dec24-vote-step-%x"
LABEL = ("Vote tracker step (0 bridge rounds, 1 validator L1 votes, 2 and 3 hash signature trackers): credit or apply "
         "what became ready (0x54cae80)")
TABLES = [(0x926A70, 4), (0x926A80, 7)]  # start and cells: the step, the vote kind of the inlined clone
# symbol pattern, start in #115, text its registered label must hold (None: not bound to a label, see the README)
FUNCTIONS = [
    (r"7outside12bridge_ready$", 0x36879A0, "Search for vote rounds that became ready"),
    (r"16in_place_collect18from_iter_in_place", 0x3D5E200, None),
    (r"9vote_step6credit$", 0x54EE070, "bridge deposit credit after a decided deposit vote"),
    (r"7outside7prune_a$", 0x5AFA5D0, "hash_sig_tracker_prune_slow_5afa5d0"),
    (r"7outside7prune_b$", 0x5AFA3B0, "hash_sig_tracker_prune_slow_5afa3b0"),
    (r"21spec_from_iter_nested\w+9from_iter", 0x5B94490, None),
    (r"7outside15clone_operation$", 0x566E8E0, "Clone for OutcomeDeployOperation"),
    (r"7outside5apply$", 0x50D3F40, None),
    (r"13drop_in_place\w+5error5Error", 0x5630000, "error-drop"),
    (r"13drop_in_place\w+21ValidatorL1VoteAction", 0x563CB50, "drop_in_place<ValidatorL1VoteAction>"),
    (r"9into_iter\w+8IntoIter\w+21ValidatorL1VoteAction\w+4Drop4drop", 0x59D4F10, "drop of alloc::vec::IntoIter<T>, element size 0xb0"),
    (r"^_rjem_sdallocx$", 0x635DE30, "_rjem_sdallocx"),
    (r"^_rjem_malloc$", 0x6355830, "_rjem_malloc"),
    (r"7raw_vec12handle_error$", 0x141E264, "handle_error"),
    (r"9panicking16panic_in_cleanup$", 0x1680CAB, "panic_in_cleanup"),
]


def _strict_object_pairs_225_0304(pairs):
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
                    str(PROBE / "Cargo.toml"), *FEATURES, "--", "-C", "save-temps", "-C", "relocation-model=pie"],
                   env=env, check=True, capture_output=True)
    need(not list(home.glob("registry/cache/*/*.crate")) and not list(home.glob("registry/src/*/*")), "registry used")
    return extract(sorted((out / "target/release/deps").glob("vote_step-*.rcgu.o")))


def extract(paths):
    result = None
    with contextlib.ExitStack() as stack:
        for elf in marks.Objects(paths, stack).elves:
            symbols = elf.get_section_by_name(".symtab")
            functions = {(s["st_shndx"], s["st_value"]): s.name for s in symbols.iter_symbols()
                         if s["st_info"]["type"] == "STT_FUNC"}
            for s in symbols.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or not isinstance(s["st_shndx"], int) or not re.search(NAME, s.name):
                    continue
                need(result is None, "duplicate body")
                section, begin, size = elf.get_section(s["st_shndx"]), s["st_value"], s["st_size"]
                rows = []
                for r in elf.get_section_by_name(".rela" + section.name).iter_relocations():
                    if begin <= r["r_offset"] < begin + size:
                        y = symbols.get_symbol(r["r_info_sym"])
                        name = y.name
                        if y["st_info"]["type"] == "STT_SECTION":
                            name = (elf.get_section(y["st_shndx"]).name if r["r_info_type"] == 2
                                    else functions[y["st_shndx"], r["r_addend"] + 4])
                        rows.append({"offset": r["r_offset"] - begin, "width": 4, "kind": r["r_info_type"],
                                     "addend": r["r_addend"], "symbol": re.sub(r"\.llvm\.\d+$", "", name)})
                table = elf.get_section_by_name(".gcc_except_table." + s.name)
                jumps = elf.get_section_by_name(".rodata." + s.name)
                need((jumps is not None) == bool(TABLES), "jump table section")
                cells = list(elf.get_section_by_name(".rela.rodata." + s.name).iter_relocations()) if jumps else []
                need(not jumps or 4 * len(cells) == jumps["sh_size"], "jump table cells")
                arms, first = [], 0
                for _, count in TABLES:
                    for i, r in enumerate(cells[first:first + count]):
                        y = symbols.get_symbol(r["r_info_sym"])
                        need((r["r_offset"], r["r_info_type"]) == (4 * (first + i), 2)
                             and y["st_shndx"] == s["st_shndx"], "jump table cell")
                        # A cell is relative to the start of its table, its relocation to the cell.
                        arms.append(y["st_value"] + r["r_addend"] - 4 * i - begin)
                    first += count
                need(first == len(cells), "jump table extent")
                result = {"code": section.data()[begin:begin + size], "relocations": rows, "lsda": table.data() if table else b"", "arms": arms}
    need(result is not None, "missing body")
    return result


def arms_of(node):
    """Where each cell of the node's two tables leads, as an offset in the function."""
    return [table + cell - START for table, count in TABLES
            for cell in struct.unpack("<%di" % count, node.read(table, 4 * count))]


def destination(node, windows, row, value, seen):
    symbol, out, reached = row["symbol"], {}, value
    if symbol.startswith(".rodata."):
        need(row["kind"] == 2 and value == TABLES[seen][0], "jump table address")
        return {"table": value}
    if symbol == "memcpy":
        need(row["kind"] == 9 and node.imports.get(value) == symbol, "import slot")
        return {"slot": value, "import": symbol}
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
    if label is None:
        return {**out, "function": reached, "label_checked": False}
    need(label in windows[reached]["label"], "registered callee %#x" % reached)
    return {**out, "function": reached}


def compare(node, windows, body, start=None):
    start = START if start is None else start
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
        need(body["code"][at:at + 4] == bytes(4), "nonzero RELA field")
        value = start + at + 4 + struct.unpack("<i", target[at:at + 4])[0]
        links.append({"offset": at, **destination(node, windows, row, value, sum("table" in k for k in links))})
    need(bool(lsda) == bool(body["lsda"]), "exception table presence")
    need(not lsda or node.read(lsda, len(body["lsda"])) == body["lsda"], "exception table")
    need(body["arms"] == arms_of(node), "jump table target")
    return target, relocations, result, links


def assemble(node, windows, body):
    target, relocations, result, links = compare(node, windows, body)
    record = {"start": START, "end": START + SIZE, "target_body_sha256": sha(target), "source_offset": 0,
              "source_length": SIZE, "source_body_sha256": sha(body["code"]), "arms": body["arms"],
              "relocations": relocations, "object_relocations": body["relocations"], "links": links,
              "lsda": body["lsda"].hex(), "raw_equal_bytes": result["raw_equal_bytes"],
              "equal_non_relocation_bytes": result["equal_non_relocation_bytes"],
              "non_relocation_bytes": result["non_relocation_bytes"]}
    window = {"id": WINDOW_ID % START, "target": "node115",
              "component": "abci", "label": LABEL, "source_kind": "first-party clean-room rebuild",
              "start": START, "end": START + SIZE, "target_body_sha256": sha(target), "evidence": REL + "/records.json",
              "boundary_basis": "Complete ELF FDE and STT_FUNC, exception and jump tables equal, resolved callees",
              "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": 0, "length": SIZE,
                         "body_sha256": sha(body["code"])},
              "relocations": {"path": REL + "/records.json", "pointer": ["records", 0, "relocations"]}}
    return body["code"], {"target_sha256": base.NODE_SHA, "records": [record]}, {"schema_version": 1, "windows": [window]}


def stored():
    record = json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_225_0304)["records"][0]
    return {"code": (HERE / "bodies.bin").read_bytes(), "relocations": record["object_relocations"],
            "lsda": bytes.fromhex(record["lsda"]), "arms": record["arms"]}


def controls(node, windows, original):
    def rejects(name, reason, change=lambda b: None, start=None):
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

    def rename(old, new):
        def change(body):
            row = next(r for r in body["relocations"] if old in r["symbol"])
            row["symbol"] = row["symbol"].replace(old, new)
        return change

    def swap(body):
        a, b = (next(r for r in body["relocations"] if r["symbol"].endswith(end)) for end in ("7prune_a", "7prune_b"))
        a["symbol"], b["symbol"] = b["symbol"], a["symbol"]

    def exchange(body):
        body["arms"][2:4] = body["arms"][3:1:-1]

    code = original["code"]
    rejects("one bit of the result tag 0x1a2", "bytes differ", flip(code.index(b"\xa2\x01")))
    rejects("one bit of the offset of the validators", "bytes differ", flip(code.index(VALIDATORS)))
    rejects("one bit of the frame size", "bytes differ", flip(code.index(b"\xb8\x03\x00\x00")))
    rejects("one relocated bit", "nonzero RELA", flip(original["relocations"][0]["offset"]))
    rejects("one exception table bit", "exception table", flip(8, "lsda"))
    rejects("steps 2 and 3 exchanged in the jump table", "jump table target", exchange)
    rejects("the two tracker calls exchanged", "destination", swap)
    rejects("unknown callee", "symbol role", rename("7outside5apply", "7outside9elsewhere"))
    rejects("short body", "object extent", lambda b: b.update(code=b["code"][:-1]))
    rejects("shifted start", "not an FDE start", start=START + 1)
    rejects("start of a callee", "FDE extent", start=0x36879A0)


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
        need(all(first[k] == body[k] for k in ("code", "lsda", "arms")), "stored body differs from the rebuild")
        compare(node, windows, first)
    raw, doc, shard = assemble(node, windows, body)
    need(raw == (HERE / "bodies.bin").read_bytes() and doc == json.loads((HERE / "records.json").read_text()), "records")
    need(shard == compiler_shard(SHARD, HERE.name), "shard")
    for r in doc["records"]:
        print("%#x..%#x %d/%d raw, %d/%d outside %d relocations" % (
            r["start"], r["end"], r["raw_equal_bytes"], SIZE, r["equal_non_relocation_bytes"],
            r["non_relocation_bytes"], len(r["relocations"])))
    if args.self_test:
        controls(node, windows, body)
    print("ok")


if __name__ == "__main__":
    main()
