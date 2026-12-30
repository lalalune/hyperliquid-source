#!/usr/bin/env python3
"""Check the two funding-mark collectors of node #115 and their rayon helpers against compiled Rust.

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

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "lthash_tables_base", HERE.parent / "RE-009-i3923-abci-dec24-lthash-tables/verify.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
need, sha, ROOT = base.need, base.sha, base.ROOT

REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/fp-abci-3923-dec24-funding-mark-collect.json"
SIZE = {"collect": 1027, "helper": 1446}
# start, role, compiled copy
BODIES = [
    (0x5B32600, "collect", "second"),
    (0x5B32A10, "collect", "first"),
    (0x5B34D90, "helper", "first"),
    (0x5B39440, "helper", "second"),
]
LABEL = {
    "collect": "rayon 1.10.0 from_par_iter::collect_extended: Vec of 24-byte funding marks from a filtered Vec<u64>",
    "helper": "rayon 1.10.0 bridge_producer_consumer::helper<vec::DrainProducer<u64>, FilterMapConsumer<ListVecConsumer, F>>, "
              "funding mark closure inlined",
}
# Callee of each copy that differs between the twins.
PER_COPY = {
    "first": {"helper": 0x5B34D90, "in_worker": 0x59EE9F0},
    "second": {"helper": 0x5B39440, "in_worker": 0x59EF040},
}
# symbol pattern, start in #115, text its registered label must hold (None: not claimed, FDE start only)
FUNCTIONS = [
    (r"^_RNvYNCNKNv.*WORKER_THREAD_STATE", 0x5BBD780, "FnOnce9call_once"),
    (r"^_RNvNt\w+rayon_core8registry15global_registry$", 0x5BBC210, "global_registry"),
    (r"^_RINvNt\w+drop_in_placeINtNt\w+rayon3vec5Drainy", 0x5B23440, "0x29f00f0"),
    (r"^_RNvXs7_\w+linked_list\w+Drop4drop", 0x567A4A0, "LinkedList"),
    (r"RawVecInnerpE7reserve21do_reserve_and_handle", 0x5963A10, "do_reserve_and_handle"),
    (r"^_RNvMs3_\w+RawVecTyNt\w+px5Mark[AB]EE8grow_one", 0x59621C0, "grow_one"),
    (r"^_RNvCs\w+_2px5quote$", 0x44D9060, None),
    (r"^_rjem_sdallocx$", 0x635DE30, "_rjem_sdallocx"),
    (r"^_rjem_malloc$", 0x6355830, "_rjem_mal"),
    (r"panic_const_add_overflow$", 0x1681DA0, "overflow_panic3add"),
    (r"9panicking5panic$", 0x1680E60, "9panicking5panic"),
    (r"9panicking9panic_fmt$", 0x1680E80, "9panicking9panic_fmt"),
    (r"9panicking18panic_bounds_check$", 0x1680CBF, "panic_bounds_check"),
    (r"9panicking16panic_in_cleanup$", 0x1680CAB, "panic_in_cleanup"),
    (r"18handle_alloc_error$", 0x141E251, "handle_alloc_error"),
]


def _strict_object_pairs_216_2234(pairs):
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
    return extract(sorted((out / "target/release/deps").glob("funding_marks-*.rcgu.o")))


class Objects:
    """Compiler objects opened together, so that a promoted constant can be followed to its own unit."""

    def __init__(self, paths, stack):
        self.elves = [ELFFile(stack.enter_context(p.open("rb"))) for p in paths]
        self.defined = {}
        for elf in self.elves:
            for s in elf.get_section_by_name(".symtab").iter_symbols():
                if s.name.startswith("anon.") and isinstance(s["st_shndx"], int):
                    self.defined[s.name] = (elf, s["st_shndx"], s["st_value"])

    def place(self, elf, relocation):
        s = elf.get_section_by_name(".symtab").get_symbol(relocation["r_info_sym"])
        if isinstance(s["st_shndx"], int):
            return elf, s["st_shndx"], s["st_value"]
        return self.defined[s.name]

    def constant(self, elf, relocation, pc_bias):
        """('text', bytes) for read-only data, ('location', path, line, column) for a panic Location."""
        owner, index, value = self.place(elf, relocation)
        section = owner.get_section(index)
        at = value + relocation["r_addend"] + pc_bias
        if section.name.startswith(".rodata"):
            text = section.data()[at:]
            need(text, "empty constant")
            return ["text", text.hex()]
        need(section.name.startswith(".data.rel.ro") and section["sh_size"] - at == 24, "Location size")
        length, line, column = struct.unpack("<QII", section.data()[at + 8:at + 24])
        pointer = [r for r in owner.get_section_by_name(".rela" + section.name).iter_relocations() if r["r_offset"] == at]
        need(len(pointer) == 1, "Location path")
        kind, text = self.constant(owner, pointer[0], 0)
        path = bytes.fromhex(text)[:length].rstrip(b"\0").decode()
        return ["location", path[path.index("/vendor/"):] if "/vendor/" in path else path, line, column]


def extract(paths):
    result = {}
    with contextlib.ExitStack() as stack:
        objects = Objects(paths, stack)
        for elf in objects.elves:
            symbols = elf.get_section_by_name(".symtab")
            functions = {(s["st_shndx"], s["st_value"]): s.name for s in symbols.iter_symbols()
                         if s["st_info"]["type"] == "STT_FUNC"}
            for s in symbols.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or not isinstance(s["st_shndx"], int):
                    continue
                found = re.match(r"_RINv(?:NtNt\w+?13from_par_iter16(collect)_extended"
                                 r"|NvNtNt\w+?24bridge_producer_consumer6(helper)).*funding_marks(?:5(first)|6(second))4pick", s.name)
                if not found:
                    continue
                key = "%s/%s" % (found[1] or found[2], found[3] or found[4])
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
    need(set(result) == {"%s/%s" % b[1:] for b in BODIES}, "missing body")
    return result


def constant(node, value, want):
    if want[0] == "text":
        text = bytes.fromhex(want[1])
        need(node.read(value, len(text)) == text, "panic text")
        return {"text": text.decode()}
    need(value in node.dynamic, "Location pointer")
    length, line, column = struct.unpack("<QII", node.read(value + 8, 16))
    path = node.read(node.dynamic[value], length).decode()
    _, ours, our_line, our_column = want
    if ours.endswith("px/lib.rs"):
        # Index panics of our own accessors. The original source position is an observation, not a match.
        need(path.endswith(".rs"), "Location file")
        return {"location": [path, line, column], "ours": True}
    # #115 keeps rayon in z_vendor/rayon, this repository in a directory that carries the version.
    ours = ours.replace("/rayon-1.10.0/", "/rayon/")
    tail = ours[re.search(r"/(library|rayon)/", ours).start():]
    need(path.endswith(tail) and (line, column) == (our_line, our_column), "library Location")
    return {"location": [path, line, column]}


def destination(node, windows, copy_name, row, value):
    if row["kind"] == 2:
        return {"at": value, **constant(node, value, row["constant"])}
    symbol, out, reached = row["symbol"], {}, value
    if row["kind"] == 9:
        if symbol == "memcpy":
            need(node.imports.get(value) == symbol, "import slot")
            return {"slot": value, "import": symbol}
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
    twin = re.match(r"_RINv(?:NtCs\w+rayon_core8registry9(in_worker)|NvNtNt\w+?24bridge_producer_consumer6(helper))", symbol)
    if twin:
        need(re.search(r"funding_marks(5first|6second)4pick", symbol)[1][1:] == copy_name, "copy")
        need(reached == PER_COPY[copy_name][twin[1] or twin[2]], "destination")
        node.fde(reached)
        need(twin[2] or "in_worker" in windows[reached]["label"], "registered callee")
        return {"function": reached}
    matches = [f for f in FUNCTIONS if re.search(f[0], symbol)]
    need(len(matches) == 1, "symbol role: " + symbol)
    _, want, label = matches[0]
    need(reached == want, "destination")
    node.fde(reached)
    need(label is None or label in windows[reached]["label"], "registered callee")
    return {**out, "function": reached}


def compare(node, windows, spec, body):
    start, kind, copy_name = spec
    size = SIZE[kind]
    end, lsda = node.fde(start)
    need(end == start + size, "FDE extent")
    need(len(body["code"]) == size, "object extent")
    target = node.read(start, size)
    relocations = [{k: r[k] for k in ("offset", "width", "kind", "addend")} for r in body["relocations"]]
    result = base.byte_progress.compare(body["code"], target, relocations)
    need(result["relocation_qualified"], "bytes differ outside relocations")
    links = []
    for row in body["relocations"]:
        at = row["offset"]
        need(body["code"][at:at + 4] == bytes(4) and row["addend"] == -4, "nonzero RELA field")
        value = start + at + 4 + struct.unpack("<i", target[at:at + 4])[0]
        links.append({"offset": at, **destination(node, windows, copy_name, row, value)})
    own = [x["at"] for x in links if x.get("ours")]
    need(len(own) == len(set(own)) == (2 if kind == "helper" else 0), "two separate index panics")
    need(node.read(lsda, len(body["lsda"])) == body["lsda"], "exception table")
    return target, relocations, result, links


def assemble(node, windows, bodies):
    raw, records, shard = b"", [], []
    for i, spec in enumerate(BODIES):
        start, kind, copy_name = spec
        body = bodies["%s/%s" % (kind, copy_name)]
        target, relocations, result, links = compare(node, windows, spec, body)
        offset, raw = len(raw), raw + body["code"]
        end = start + SIZE[kind]
        records.append({"start": start, "end": end, "role": kind, "copy": copy_name, "target_body_sha256": sha(target),
                        "source_offset": offset, "source_length": SIZE[kind], "source_body_sha256": sha(body["code"]),
                        "relocations": relocations, "object_relocations": body["relocations"], "links": links,
                        "lsda": body["lsda"].hex(), "raw_equal_bytes": result["raw_equal_bytes"],
                        "equal_non_relocation_bytes": result["equal_non_relocation_bytes"],
                        "non_relocation_bytes": result["non_relocation_bytes"]})
        shard.append({"id": "node115-abci-3923-dec24-funding-marks-%x" % start, "target": "node115",
                      "component": "exchange", "dependency": "vendored-crates", "label": LABEL[kind],
                      "source_kind": "vendored-crate rebuild", "start": start, "end": end,
                      "target_body_sha256": sha(target), "evidence": REL + "/records.json",
                      "boundary_basis": "Complete ELF FDE and STT_FUNC, exception table equal, resolved callees",
                      "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": offset, "length": SIZE[kind],
                                 "body_sha256": sha(body["code"])},
                      "relocations": {"path": REL + "/records.json", "pointer": ["records", i, "relocations"]}})
    return raw, {"target_sha256": base.NODE_SHA, "records": records}, {"schema_version": 1, "windows": shard}


def stored():
    raw = (HERE / "bodies.bin").read_bytes()
    return {"%s/%s" % (r["role"], r["copy"]): {
        "code": raw[r["source_offset"]:r["source_offset"] + r["source_length"]],
        "relocations": r["object_relocations"], "lsda": bytes.fromhex(r["lsda"])}
        for r in json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_216_2234)["records"]}


def controls(node, windows, bodies):
    collect, helper = BODIES[1], BODIES[2]

    def rejects(name, reason, spec, change=lambda b: None):
        body = copy.deepcopy(bodies["%s/%s" % spec[1:]])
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

    def row(body, test):
        return next(r for r in body["relocations"] if test(r))

    def line(body):
        row(body, lambda r: r["kind"] == 2 and r["constant"][0] == "location" and "rayon" in r["constant"][1])["constant"][2] += 1

    def text(body):
        found = row(body, lambda r: r["kind"] == 2 and r["constant"][0] == "text")["constant"]
        found[1] = "%02x" % (int(found[1][:2], 16) ^ 1) + found[1][2:]

    def rename(body):
        row(body, lambda r: r.get("symbol") == "_rjem_malloc")["symbol"] = "_rjem_sdallocx"

    free = {k: next(i for i in range(300, SIZE[k]) if not any(r["offset"] <= i < r["offset"] + 4 for r in
            bodies[k + "/first"]["relocations"])) for k in SIZE}
    rejects("one code bit of the collector", "bytes differ", collect, flip(free["collect"]))
    rejects("one code bit of the helper", "bytes differ", helper, flip(free["helper"]))
    rejects("one bit of the modulus 10000", "bytes differ", helper, flip(0x187))
    rejects("one relocated bit", "nonzero RELA", helper, flip(bodies["helper/first"]["relocations"][0]["offset"]))
    rejects("one exception table bit", "exception table", helper, flip(8, "lsda"))
    rejects("library Location line", "library Location", helper, line)
    rejects("one panic text bit", "panic text", helper, text)
    rejects("wrong allocator symbol", "destination", helper, rename)
    rejects("helper copy at its twin", "copy", (BODIES[3][0], "helper", "second"),
            lambda b: b.update(bodies["helper/first"]))
    rejects("collector copy at its twin", "copy", (BODIES[0][0], "collect", "second"),
            lambda b: b.update(bodies["collect/first"]))
    rejects("short body", "object extent", helper, lambda b: b.update(code=b["code"][:-1]))
    rejects("shifted start", "not an FDE start", (helper[0] + 1, *helper[1:]))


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
        # Symbol hashes and vendor paths follow the checkout path; code, tables and field layout do not.
        for key, body in first.items():
            need(all(body[k] == bodies[key][k] for k in ("code", "lsda")), "stored body differs from the rebuild")
            compare(node, windows, next(b for b in BODIES if "%s/%s" % b[1:] == key), body)
    raw, doc, shard = assemble(node, windows, bodies)
    need(raw == (HERE / "bodies.bin").read_bytes() and doc == json.loads((HERE / "records.json").read_text()), "records")
    need(shard == json.loads(SHARD.read_text()), "shard")
    for r in doc["records"]:
        print("%#x..%#x %-7s %-6s %d/%d raw, %d/%d outside %d relocations" % (
            r["start"], r["end"], r["role"], r["copy"], r["raw_equal_bytes"], r["source_length"],
            r["equal_non_relocation_bytes"], r["non_relocation_bytes"], len(r["relocations"])))
    if args.self_test:
        controls(node, windows, bodies)
    print("ok")


if __name__ == "__main__":
    main()
