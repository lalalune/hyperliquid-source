"""Bind direct L1Map::remove bodies and their searches to Linux x86-64 node #115."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
removal = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-removal/verify.py"))
search = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-search/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, require

read_at, sha = removal["read_at"], removal["sha"]
bucket = removal["bucket"]
PREFIX = "_ZN12node115_base6l1_map18L1Map$LT$K$C$V$GT$6remove17h"
ANCHOR = 0x2dcd040


EXPECTED_ROOTS_EXACT = ['//! ThinLTO layout probes for the node #115 direct removal paths.', 'use node115_base::l1_map::L1Map;', 'use std::cmp::Reverse;', 'use std::hint::black_box;', '#[global_allocator]', 'static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', '#[derive(PartialEq, Eq, PartialOrd, Ord)]', 'struct Priority(Reverse<u32>, u64);', '', 'type Inner = L1Map<u64, [u64; 3]>;', 'type Entries = Vec<L1Map<u64, [u64; 75]>>;', 'macro_rules! retain {', '    ($($name:ident: $k:ty, $v:ty;)*) => {', '        $(', '            #[unsafe(no_mangle)]', '            static $name: fn(&mut L1Map<$k, $v>, &$k) -> Option<$v> = L1Map::remove;', '        )*', '        fn main() {', '            $(', '                black_box(&$name);', '                black_box(std::ptr::drop_in_place::<$v> as unsafe fn(*mut $v));', '            )*', '        }', '    };', '}', 'retain! {', '    // Equal outer functions can disagree on search order.', '    CASE000: (Reverse<u32>, u64), u64;', '    CASE001: Priority, u64;', '    CASE002: (u32, u64), u64;', '    CASE003: (u64, u32), u64;', '    CASE016: u64, u64;', '    CASE022: [u8; 20], [u64; 3];', '    CASE023: [u8; 20], L1Map<u64, u64>;', '    CASE024: [u8; 20], (u64, u64);', '    CASE040: u64, std::num::NonZeroU64;', '    CASE083: [u8; 20], Entries;', '    CASE097: [u8; 20], (Inner, u64);', '    CASE107: [u8; 20], L1Map<u64, [u64; 11]>;', '    CASE108: [u8; 20], L1Map<u64, [u64; 3]>;', '    CASE120: u64, [u32; 4];', '    CASE121: u64, [u8; 16];', '    CASE139: [u8; 20], Vec<u8>;', '    CASE141: u64, [u8; 32];', '    CASE146: [u8; 20], L1Map<u64, [u64; 5]>;', '    CASE200: [u8; 32], ();', '    CASE201: [u8; 20], (Vec<u8>, u64, u64);', '    CASE202: [u8; 20], (Vec<u8>, u64);', '    CASE203: [u8; 20], (Vec<u8>, Vec<u8>);', '    CASE204: [u8; 20], Vec<i8>;', '    CASE205: [u8; 20], L1Map<[u8; 20], u64>;', '    // Vary the stride of the inner map without changing the outer value size.', '    CASE144: [u8; 20], L1Map<u64, [u64; 2]>;', '    CASE145: [u8; 20], L1Map<u64, [u64; 4]>;', '    CASE147: [u8; 20], L1Map<u64, [u64; 6]>;', '    CASE148: [u8; 20], L1Map<u64, [u64; 7]>;', '    CASE149: [u8; 20], L1Map<u64, [u64; 8]>;', '    CASE150: [u8; 20], L1Map<u64, [u64; 9]>;', '    CASE151: [u8; 20], L1Map<u64, [u64; 10]>;', '    CASE152: [u8; 20], L1Map<u64, [u64; 12]>;', '    CASE153: [u8; 20], L1Map<u64, [u64; 13]>;', '    CASE154: [u8; 20], L1Map<u64, [u64; 14]>;', '    CASE155: [u8; 20], L1Map<u64, [u64; 15]>;', '    CASE156: [u8; 20], L1Map<u64, [u64; 16]>;', '    CASE157: [u8; 20], L1Map<[u8; 20], [u64; 1]>;', '    CASE158: [u8; 20], L1Map<[u8; 20], [u64; 2]>;', '    CASE159: [u8; 20], L1Map<[u8; 20], [u64; 3]>;', '    CASE160: [u8; 20], L1Map<[u8; 20], [u64; 4]>;', '    CASE161: [u8; 20], L1Map<[u8; 20], [u64; 5]>;', '    CASE162: [u8; 20], L1Map<[u8; 20], [u64; 6]>;', '    CASE163: [u8; 20], L1Map<[u8; 20], [u64; 8]>;', '    CASE164: [u8; 20], L1Map<[u8; 20], [u64; 9]>;', '    CASE165: [u8; 20], L1Map<[u8; 20], [u64; 11]>;', '    CASE166: [u8; 20], L1Map<[u8; 20], [u64; 13]>;', '    CASE210: [u8; 20], (L1Map<u64, [u64; 5]>, u64);', '    CASE211: [u8; 20], (L1Map<u64, u64>, u64);', '    CASE212: [u8; 20], (L1Map<[u8; 20], u64>, u64);', '    CASE213: [u8; 20], (L1Map<u64, [u64; 11]>, u64);', '    CASE214: [u8; 20], (L1Map<u64, [u64; 13]>, u64);', '}']

def roots_exact_mismatch(value):
    return None if list(value) == EXPECTED_ROOTS_EXACT else 'roots.rs'

EXPECTED_VALIDATION_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Build c', 'Rejected three alternative key orders/layouts, threshold 32 and a redirected search.', '22 production functions, 16668 bytes', "Direct alloc bodies: {'binary_search_by': 17, 'from_iter': 20, 'wrap_copy': 17, 'remove_kv': 10, 'remove': 10}", "Further tree bodies: {'remove_leaf_kv': 17, 'bulk_steal_right': 15, 'remove_kv_tracking': 17, 'merge_tracking_child_edge': 11, 'bulk_steal_left': 15}", '64 new, 107 rechecked, 143042 bytes total.', 'Build d', 'Rejected three alternative key orders/layouts, threshold 32 and a redirected search.', '22 production functions, 16668 bytes', "Direct alloc bodies: {'binary_search_by': 17, 'from_iter': 20, 'wrap_copy': 17, 'remove_kv': 10, 'remove': 10}", "Further tree bodies: {'remove_leaf_kv': 17, 'bulk_steal_right': 15, 'remove_kv_tracking': 17, 'merge_tracking_child_edge': 11, 'bulk_steal_left': 15}", '64 new, 107 rechecked, 143042 bytes total.', '     Running tests/map_search.rs (offline)', '', 'running 3 tests', 'test direct_removal_demotes_before_the_next_entry_lookup ... ok', 'test tree_miss_also_rechecks_the_length_but_occupied_removal_does_not ... ok', 'test hit_and_insertion_point_across_every_split ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.28s']

def validation_exact_mismatch(value):
    return None if list(value) == EXPECTED_VALIDATION_EXACT else 'validation.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if roots_exact_mismatch((_packet / 'roots.rs').read_text().splitlines()):
        raise SystemExit('roots.rs exact mismatch')
    if validation_exact_mismatch((_packet / 'validation.txt').read_text().splitlines()):
        raise SystemExit('validation.txt exact mismatch')

_exact_packet_check()

def inputs(directory):
    objects, roots = {}, {}
    for path in sorted(directory.glob("demote.demote.*rcgu.o")):
        build = bucket["Build"](path.read_bytes())
        for name, section, offset in build.symbols:
            if not section:
                continue
            objects[name] = build, section, offset
            if name.startswith("CASE"):
                (pos, kind, addend, (label, dest, value)), = build.operands(section)
                require((offset, 1, 0, 0) == (pos, kind, addend, value), "root pointer")
                symbol = bucket["code_symbol"](build, label, dest)
                require(symbol.startswith(PREFIX) and name not in roots, "method pointer")
                roots[name] = symbol
    return objects, roots


def source(objects, name):
    build, section, index = objects[name]
    require(index == 0 and section.startswith(".text"), "function offset")
    return build.functions[name]


def linked(image, start):
    _, end = image.exact_fde(start)
    return read_at(image, start, end - start)


def calls(image, objects, slot, name, start, target, data_binding=None):
    build, section, _ = objects[name]
    edges = []
    for pos, kind, addend, (label, sec, value) in build.operands(section):
        require(addend == -4, "relative addend")
        dest = start + pos + 4 + struct.unpack_from("<i", target, pos)[0]
        row = dict(offset=pos, kind=kind, destination=dest)
        if kind == 2 and data_binding is not None:
            owner = build
            if not sec:
                owner, sec, value = objects[label]
            row.update(data_binding(image, owner, sec, value, dest))
        elif kind == 9:
            if label == "memcmp":
                require(dest == slot, "memcmp import")
            else:
                fixed, = [v for k, v in removal["FIXED"].items() if label.endswith(k)]
                require(image.relative().get(dest) == fixed, "GOT binding")
                row["resolved"] = fixed
            row["symbol"] = label
        elif kind == 4 and label == "_Unwind_Resume":
            require(bucket["plt_import"](image, dest) == label, "unwind import")
            row["import"] = label
        else:
            require(kind == 4 and target[pos - 1] == 0xe8, "direct call")
            symbol = bucket["code_symbol"](build, label, sec)
            body, masks = source(objects, symbol)
            other = linked(image, dest)
            row.update(symbol=symbol, target_hash=sha(other), target_size=len(other),
                       source_hash=sha(body), source_size=len(body))
            if len(other) == len(body):
                row["comparison"] = compare(body, other, masks)
        edges.append(row)
    return edges


def matches(edge):
    return edge.get("comparison", {}).get("relocation_qualified", False)


def method(symbol):
    return symbol.split("17h")[0].split("$")[-1].lstrip("0123456789")


def witness(image, objects, slot, roots, start, target, candidates):
    passed = []
    for layout in sorted(candidates):
        name = roots[layout]
        body, fields = source(objects, name)
        result = compare(body, target, fields)
        if not result["relocation_qualified"]:
            continue
        edges = calls(image, objects, slot, name, start, target)
        require(len(edges) == len(fields), "unbound field")
        agree = [method(e["symbol"]) for e in edges if matches(e)]
        if "binary_search_by" in agree and "wrap_copy" in agree:
            passed.append((len(agree), layout, edges))
    if not passed:
        return None
    return sorted(passed, key=lambda e: (-e[0], e[1]))[0], [layout for _, layout, _ in passed]


def check_anchor(image, objects, roots, slot, rows):
    caller = 0x23fea20
    caller_body = linked(image, caller)
    pos = 0x23fed75 - caller
    require(caller_body[pos] == 0xe8 and caller + pos + 5 + struct.unpack_from("<i", caller_body, pos + 1)[0]
            == ANCHOR, "caller displacement")
    target = linked(image, ANCHOR)
    require(target[0x42:0x48] == bytes.fromhex("4983fc1f0f87"), "post-removal threshold")
    row = rows[ANCHOR]
    require(row["layout"] == "CASE001", "key order")
    children = {method(e["symbol"]): e["destination"] for e in row["bindings"] if matches(e)}
    require(children == {"remove": 0x243ffd0, "binary_search_by": 0x24cacc0,
                         "from_iter": 0x23525b0, "wrap_copy": 0x24dfc10}, "anchor edges")
    for layout in ["CASE000", "CASE002", "CASE003"]:
        body, fields = source(objects, roots[layout])
        require(len(body) == len(target) and compare(body, target, fields)["relocation_qualified"],
                "control parent")
        require(not witness(image, objects, slot, roots, ANCHOR, target, [layout]), "wrong key accepted")
    body, fields = source(objects, row["symbol"])
    changed = bytearray(target)
    changed[0x45] = 32
    require(not compare(body, changed, fields)["relocation_qualified"], "threshold mutation")
    changed = bytearray(target)
    struct.pack_into("<i", changed, 172, 0x24c5280 - ANCHOR - 176)
    require(compare(body, changed, fields)["relocation_qualified"]
            and not witness(image, objects, slot, roots, ANCHOR, changed, ["CASE001"]), "redirect")
    print("Rejected three alternative key orders/layouts, threshold 32 and a redirected search.")
    return dict(start=caller, end=caller + len(caller_body), call=caller + pos,
                target_hash=sha(caller_body), destination=ANCHOR)


def verify(image, objects, roots):
    slot = search["memcmp_slot"](image)
    by_size = defaultdict(list)
    for layout, name in roots.items():
        body, fields = source(objects, name)
        require(all(f["offset"] >= 8 for f in fields), "masked prefix")
        by_size[len(body), body[:8]].append(layout)
    rows, code = {}, bytearray()

    def add(start, symbol, dependency, **kwargs):
        target = linked(image, start)
        body, fields = source(objects, symbol)
        result = compare(body, target, fields)
        require(len(target) == len(body) and result["relocation_qualified"], "body mismatch")
        rows[start] = dict(start=start, end=start + len(body), symbol=symbol, method=method(symbol),
                           dependency=dependency, source_offset=len(code), source_body_sha256=sha(body),
                           target_body_sha256=sha(target), relocations=fields, comparison=result, **kwargs)
        code.extend(body)

    base, text = image.text_bytes()
    for start in image.starts:
        end = image.fde_ends[start]
        if not base <= start < end <= base + len(text):
            continue
        candidates = by_size.get((end - start, text[start - base:start - base + 8]))
        if not candidates:
            continue
        chosen = witness(image, objects, slot, roots, start, linked(image, start), candidates)
        if chosen:
            (_, layout, edges), compatible = chosen
            add(start, roots[layout], None, layout=layout, compatible=compatible, bindings=edges)
    caller = check_anchor(image, objects, roots, slot, rows)
    print(f"{len(rows)} production functions, {len(code)} bytes")
    helpers = defaultdict(list)
    for start, row in rows.items():
        for edge in row["bindings"]:
            if not matches(edge) or not (edge["symbol"].startswith("_ZN5alloc")
                                         or "alloc..vec..spec_from_iter..SpecFromIter" in edge["symbol"]):
                continue
            helpers[edge["destination"]].append(dict(parent=start, offset=edge["offset"], symbol=edge["symbol"]))
    direct = set(helpers)
    # Follow the selected specialization down to leaf deletion and balancing.
    pending = list(helpers)
    while pending:
        addr = pending.pop()
        name = helpers[addr][0]["symbol"]
        if method(name) not in ("remove", "remove_kv", "remove_kv_tracking", "remove_leaf_kv"):
            continue
        build, section, _ = objects[name]
        target = linked(image, addr)
        for pos, kind, addend, (label, sec, _) in build.operands(section):
            if kind != 4:
                continue
            child = bucket["code_symbol"](build, label, sec)
            if not child.startswith("_ZN5alloc11collections") or method(child) not in removal["METHODS"]:
                continue
            require(target[pos - 1] == 0xe8 and addend == -4, "tree call")
            dest = addr + pos + 4 + struct.unpack_from("<i", target, pos)[0]
            body, fields = source(objects, child)
            other = linked(image, dest)
            if len(other) != len(body) or not compare(body, other, fields)["relocation_qualified"]:
                continue
            if dest not in helpers:
                pending.append(dest)
            helpers[dest].append(dict(parent=addr, offset=pos, symbol=child))

    for dest, refs in sorted(helpers.items()):
        name = refs[0]["symbol"]
        require(all(source(objects, name) == source(objects, ref["symbol"]) for ref in refs),
                "conflicting helper bytes")
        if method(name) == "binary_search_by":
            _, fields = source(objects, name)
            build, section, _ = objects[name]
            for _, kind, addend, (label, _, _) in build.operands(section):
                require((kind, addend, label) == (9, -4, "memcmp"), "search import symbol")
            require(search["bindings_ok"](dest, linked(image, dest), fields, slot), "search GOT")
        add(dest, name, "rust-alloc", parents=refs)
    print("Direct alloc bodies:", dict(Counter(rows[addr]["method"] for addr in direct)))
    print("Further tree bodies:", dict(Counter(rows[a]["method"] for a in helpers.keys() - direct)))

    registry = json.loads((HERE.parents[1] / "byte-windows.json").read_bytes())
    old = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"
           and w["evidence"] != str((HERE / "records.json").relative_to(HERE.parents[2]))}
    records, rechecked = [], []
    for addr, row in sorted(rows.items()):
        if addr in old:
            require(old[addr]["end"] == row["end"] and old[addr]["target_body_sha256"]
                    == row["target_body_sha256"], "existing interval")
            rechecked.append(dict(row, prior_id=old[addr]["id"]))
        else:
            records.append(row)
    print(f"{len(records)} new, {len(rechecked)} rechecked, {len(code)} bytes total.")
    return dict(target_sha256=SHA256, caller=caller, records=records, rechecked=rechecked), code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    doc, code = verify(load_image(), *inputs(args.directory))
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")
