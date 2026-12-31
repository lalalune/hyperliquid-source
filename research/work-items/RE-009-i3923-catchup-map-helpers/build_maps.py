# SPDX-License-Identifier: MIT
"""Compile-only selector and history map experiment. No linked image input."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-009-i3923-catchup-cleanup"
sys.path.insert(0, str(PRIOR))
from layout_build import FLAGS, MAINT, ROOT, SYMBOL, build, digest, require, sources, unwind  # noqa: E402

FRONT_UNITS = 18


def json_bytes(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":"), default=bytes.hex) + "\n").encode()


def stage(folder, omit):
    # Reuse the earlier vector-backed selector control. Do not edit any
    # historical source or include the optional LLVM scheduling pass.
    sources(folder, False)
    src = folder / "end_root.rs"
    front = folder / "front.rs"
    top = src.read_text()
    start = top.index("#[derive(Clone, Copy)]\npub struct Raw(")
    end = top.index("mod engine {", start)
    types = top[start:end]
    require(types.count("pub struct") == 2 and "pub struct Linked(" in types, "history rows")
    front.write_text(front.read_text() + "\n" + types + (HERE / "map_users.rs").read_text())
    extra = []
    for name in ("push", "tree"):
        if name != omit:
            extra.extend(f"    black_box({name}_{t} as *const ());" for t in ("raw", "linked"))
    top = build.replace(top, types, "")
    top = build.replace(top, "    retain();", "\n".join([*extra, "    retain();"]))
    alloc = (MAINT / "alloc.rs").read_text()
    if omit != "resize":
        alloc = build.replace(alloc, 'unsafe extern "C" {', '''unsafe extern "C" {
    fn _rjem_realloc(p: *mut u8, n: usize) -> *mut u8;
    fn _rjem_rallocx(p: *mut u8, n: usize, flags: i32) -> *mut u8;''')
        alloc = build.replace(alloc, "    unsafe fn dealloc(", """    #[inline]
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let a = l.align();
        let flag = if a <= 16 && a <= n { 0 } else { a.trailing_zeros() as i32 };
        if flag == 0 {
            unsafe { _rjem_realloc(p, n) }
        } else {
            unsafe { _rjem_rallocx(p, n, flag) }
        }
    }
    unsafe fn dealloc(""")
    (folder / "alloc.rs").write_text(alloc)
    src.write_text(build.replace(top, str(MAINT / "alloc.rs"), "alloc.rs"))


def definitions(folder):
    names = defaultdict(list)
    for path in sorted(folder.glob("end_root.*.rcgu.o")):
        if not path.name.startswith(("end_root.end_root.", "end_root.libfront.")):
            continue
        obj = unwind.Object(path.read_bytes())
        for group, sec, start, n in obj.functions():
            for name in group:
                names[name].append((obj, sec, start, n, path.name.split(".")[1]))
    return names


def attributes(names):
    # Discover the two specializations in the calibration build, since
    # moving Raw and Linked across crates changes their mangled symbols.
    trees = [n for n in names if "btree..map..Iter" in n and "9next_back17h" in n]
    drops = [n for n in names if "drop_in_place" in n and "l1_map..L1Map$LT$u64" in n]
    require(len(trees) == len(drops) == 2, "iterator and map drop names")
    old = json.loads((build.HERE / "controls.json").read_bytes())["inline_drop"]
    return ([f"-Cllvm-args=-force-attribute={n}:noinline" for n in sorted(trees)]
            + [f"-Cllvm-args=-force-attribute={n}:alwaysinline" for n in sorted(drops)]
            + [f"-Cllvm-args=-force-attribute={old['thread']}:nounwind"])


def compile_once(folder, omit, options):
    stage(folder, omit)
    flags = [*FLAGS, "--diagnostic-width=160", f"--remap-path-prefix={ROOT}=repo",
             f"--remap-path-prefix={folder}=selector"]

    def rlib(name, count, *extra):
        path = folder / f"lib{name}.rlib"
        subprocess.run([*flags, "--crate-type=rlib", "--crate-name", name, f"-Ccodegen-units={count}",
                        *extra, "-o", path, folder / f"{name}.rs"], check=True, cwd=folder)
        return str(path)

    up = rlib("up", 16)
    cfg = []
    if omit != "push":
        cfg += ["--cfg", "queue"]
    if omit != "tree":
        cfg += ["--cfg", "tree"]
    front = rlib("front", FRONT_UNITS, "--extern", "core_up=" + up, *cfg)
    launcher = rlib("engine", 2, "--extern", "up=" + up, "-Cllvm-args=-force-attribute=launch:alwaysinline")
    # The calibration does not need the final link. Never run either artifact.
    opt = ["--emit=obj"] if options is None else [*options, "-Csave-temps"]
    subprocess.run([*flags, "--extern", "up=" + front, "--extern", "maintenance=" + launcher,
                    "-L", folder, "--crate-type=staticlib", "--crate-name=end_root", "-Ccodegen-units=16",
                    "-Clto=thin", "-Crelocation-model=pie", *opt, "--out-dir", folder, folder / "end_root.rs"],
                   cwd=folder, check=True)
    return definitions(folder)

def read_value(obj, index):
    _, _, sec, at, size = obj.syms[index]
    require(sec != 0, "undefined referenced constant")
    raw = obj.section(sec)
    return (raw[at:at + size] if size else raw[at:]), obj.relocations(sec)


def constant(obj, index):
    # Literal panic strings are unrelocated. A core::panic::Location
    # points at a source filename via one R_X86_64_64 reference.
    data, relocations = read_value(obj, index)
    if not relocations:
        return {"text": data.decode()}
    require(len(data) == 24 and data[:8] == bytes(8) and list(relocations) == [0], "location cell")
    (kind, pointer, addend), = relocations.values()
    require(kind == 1 and addend == 0, "location address")
    source, links = read_value(obj, pointer)
    size, line, column = struct.unpack_from("<QII", data, 8)
    require(not links and size <= len(source), "filename")
    return {"location": [source[:size].decode(), line, column]}


def canonical(name):
    return re.sub(r"\.llvm\.\d+$", "", name.removeprefix(".text."))


class Program:
    def __init__(self, names):
        self.names = names
        self.root, = [n for n in names if SYMBOL in n]

    def fields(self, name):
        (obj, sec, _, _, _), = self.names[name]
        return [(p, kind, addend, obj.symbol(sym).removeprefix(".text."), sym)
                for p, (kind, sym, addend) in sorted(obj.relocations(sec).items())]

    def records(self, name):
        (obj, sec, start, size, unit), = self.names[name]
        require(start == 0 and len(obj.section(sec)) == size, "whole section")
        body, spans = obj.body(sec, start, size)
        fields = []
        for p, kind, addend, symbol, index in self.fields(name):
            require(kind in (2, 4, 9) and addend == -4 and body[p:p + 4] == bytes(4), "unplaced RELA")
            fields.append([p, kind, addend, canonical(symbol), constant(obj, index) if kind == 2 else None])
        require(tuple((f[0], 4) for f in fields) == spans, "field extents")
        frame = obj.frame(sec, 0)
        require(frame["range"] == size, "whole frame")
        return dict(symbol=canonical(name), unit=unit, body=body.hex(), fields=fields,
                    frame={k: frame[k] for k in (*unwind.FIELDS, "sites", "filters")})

    def maps(self):
        out = {}
        paths = {"collect": "BTreeMap", "queue": "10insert_mut17h"}
        for role, token in paths.items():
            rows = [f for f in self.fields(self.root)
                    if token in f[3] and (role == "queue" or "9from_iter17h" in f[3])]
            require(len(rows) == 2 and rows[0][3] != rows[1][3], "selector map calls")
            for history, (pos, kind, addend, name, _) in zip(("raw", "linked"), rows, strict=True):
                require((kind, addend) == (4, -4), "map call")
                out[history + "." + role] = (pos, name)
        return out

    def connected(self, resize=False):
        paths = {}
        roots = self.maps()
        nodes = {k: name for k, (_, name) in roots.items()}
        for first, role, identifier in (
            ("collect", "sort", "14driftsort_main17h"),
            ("collect", "bulk", "9bulk_push17h"),
            ("sort", "drift", "5drift4sort17h"),
            ("queue", "grow", "4grow17h"),
            ("queue", "wrap", "9wrap_copy17h"),
            ("grow", "reserve", "8grow_one17h"),
            ("reserve", "finish", "11finish_grow17h"),
        ):
            for history in ("raw", "linked"):
                parent = history + "." + first
                key = history + "." + role
                edges = [(off, name) for off, _, _, name, _ in self.fields(nodes[parent]) if identifier in name]
                callee, = {name for _, name in edges}
                nodes[key] = callee
                paths[key] = [parent, [pos for pos, _ in edges]]
        for role in ("wrap", "finish"):
            require(nodes["raw." + role] == nodes.pop("linked." + role), "shared child")
        if resize:
            return self.records(nodes["raw.finish"])
        values = {key: self.records(symbol) for key, symbol in nodes.items()}
        # Keep diagnostics at unresolved boundaries. Do not descend through
        # unequal-length functions using another function's field offsets.
        adjacent = {}
        for key, name in nodes.items():
            for offset, _, _, child, _ in self.fields(name):
                if child in nodes.values() or child not in self.names:
                    continue
                (unit, sec, start, size, _), = self.names[child]
                raw = unit.body(sec, start, size)[0]
                adjacent[f"{key}:{offset}"] = [canonical(child), size, digest(raw)]
        require(len({v["symbol"] for v in values.values()}) == len(values), "label collision")
        (obj, sec, offset, n, _), = self.names[self.root]
        body, _ = obj.body(sec, offset, n)
        selector = {"sha256": digest(body), "relas": [f[:3] for f in self.fields(self.root)],
                    "maps": {k: [p, canonical(n)] for k, (p, n) in roots.items()}}
        return {"selector": selector, "records": values, "edges": paths, "adjacent": adjacent}


def controls(names):
    p = Program(names)
    out = {}
    for key, (_, name) in p.maps().items():
        (obj, sec, pos, size, _), = names[name]
        body = obj.body(sec, pos, size)[0]
        token = "14driftsort_main" if key.endswith(".collect") else "4grow17h"
        (at, kind), = [(i, k) for i, k, _, ref, _ in p.fields(name) if token in ref]
        out[key] = [size, digest(body), at, kind]
    return out


def compile_profile(omit, flags):
    with tempfile.TemporaryDirectory() as d:
        names = compile_once(Path(d), omit, flags)
        if flags is None:
            return attributes(names)
        if omit == "resize":
            node = Program(names).connected(resize=True)
            raw = bytes.fromhex(node["body"])
            return [len(raw), digest(raw), [v[3] for v in node["fields"]]]
        if omit:
            return controls(names)
        return Program(names).connected()


def build_maps():
    flags = compile_profile(None, None)
    result = compile_profile(None, flags)
    result["controls"] = {k: compile_profile(k, flags) for k in ("push", "tree", "resize")}
    return json_bytes(result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new file outside the evidence packet")
    path = parser.parse_args().output.resolve()
    require(not path.is_relative_to(HERE), "output inside evidence packet")
    content = build_maps()
    with path.open("xb") as f:
        f.write(content)
    print(len(content), digest(content))
