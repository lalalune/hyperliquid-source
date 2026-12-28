"""Extract task tables and the Rust functions on both sides of their relocations."""
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PROBE = HERE.parent/"RE-012-node115-agy-runtime-batch3/probe"
SOURCE = runpy.run_path(str(HERE.parent/"RE-012-i3927-thread-closure-tables/witness.py"))
Object, require = SOURCE["Object"], SOURCE["require"]
# Constructor, size, all PC32 fields, vtable, size, drop and poll.
TASKS = {
    "stream": (0x2E06AC0, 882, [493], 0x6451AB8, 264, 0x2DE04B0, 0x2E075F0),
    "client": (0x2E06E40, 882, [493], 0x6451AD8, 280, 0x2DDFD00, 0x2E071C0),
    "disable": (0x5A6CFB0, 577, [349, 489], 0x64B8AC8, 288, 0x5A59220, 0x5A6D200),
}


def name(symbol):
    # Temporary workspace path can change rustc v0 disambiguators.
    symbol = re.sub(r"Cs[A-Za-z0-9]+_", "Cs_", symbol)
    return re.sub(r"\.Lanon\.[0-9a-f]{32}\.", ".Lanon.", symbol)


def function(obj, entry):
    row = SOURCE["function"](obj, entry)
    row["name"] = name(row["name"])
    for field in row["fields"]:
        field["symbol"] = name(field["symbol"])
    row["unwind"] = SOURCE["unwind"](obj.frame(entry[1], entry[2]))
    return row


def extract(files, workers):
    objects = [Object(f.read_bytes()) for f in files]
    tables = {}
    for task, (_, size, fields, _, _, _, _) in TASKS.items():
        if workers and task == "disable":
            continue
        def matches(n):
            if task == "disable":
                return "13node_disabler" in n
            return "7channel7delayed" in n and ("5users4Pair" if task == "client" else "5users1X") in n
        (obj, entry), = [(o, f) for o in objects for f in o.functions()
                         if f[3] == size and any(matches(n) for n in f[0])]
        _, idx, pos, _ = entry
        sections = set()
        for offset in fields:
            kind, sym, addend = obj.relocations(idx)[pos + offset]
            _, _, section, base, _ = obj.syms[sym]
            require(kind == 2 and base + addend == -4 and
                    obj.section_name(section).startswith(".data.rel.ro."), "PC32")
            sections.add(section)
        section, = sections
        body = obj.section(section)
        require(len(body) == 32 and sorted(obj.relocations(section)) == [0, 24], "table extent")
        methods = []
        for offset in (0, 24):
            kind, sym, addend = obj.relocations(section)[offset]
            _, _, index, start, _ = obj.syms[sym]
            require(kind == 1 and addend == 0 and index > 0, "absolute method")
            method, = [f for f in obj.functions() if f[1:3] == (index, start)]
            methods.append(dict(offset=offset, kind=kind, addend=addend, **function(obj, method)))
        tables[task] = dict(parent=function(obj, entry), body=body.hex(), methods=methods)
        if workers:
            callees = {}
            for label, key in (("send", "4send"), ("receive", "6PollFn")):
                ref, = [r for r in methods[1]["fields"] if key in r["symbol"]]
                require(ref["kind"] == 4 and ref["addend"] == -4, "poll direct reference")
                (unit, fn), = [(o, f) for o in objects for f in o.functions()
                               if ref["symbol"] in [name(n) for n in f[0]]]
                require(unit is not obj, "external call")
                callees[label] = dict(site=ref["offset"], **function(unit, fn))
            tables[task]["callees"] = callees
    return tables


def configure(folder):
    dest = folder/"probe"
    shutil.copytree(PROBE, dest)
    manifest = dest/"Cargo.toml"
    require((dest/"../../../src").resolve() == ROOT/"src", "workspace depth")
    # Preserve the relative depth of the original vendored dependencies.
    manifest.write_text(manifest.read_text().replace("../../../../src/", "../../../src/"))
    users = dest/"node/src/users.rs"
    source = users.read_text()
    for fn in ("a2", "b2"):
        line, = [line for line in source.splitlines(True) if line.startswith("pub fn " + fn + "(")]
        require("delayed_extra(label, named)" in line, "second builder")
        source = source.replace(line, "")
    users.write_text(source.replace("delayed_extra, ", ""))
    main = dest/"hl/src/main.rs"
    main.write_text(main.read_text().replace("node::users::a2 as *const (), ", "")
                    .replace(", node::users::b2 as *const ()", ""))
    require((dest/"node/src/channel.rs").read_bytes() == (PROBE/"node/src/channel.rs").read_bytes(),
            "channel source drift")
    return dest


def rebuild():
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        folder = Path(tmp)
        results = {}
        for mode, source in [("builders", PROBE), ("workers", configure(folder))]:
            target = folder/"target"
            cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j3",
                   "--manifest-path", source/"Cargo.toml", "--target-dir", target]
            if mode == "workers":
                cmd.extend(["--features", "hl/workers"])
            env = dict(os.environ, CARGO_HOME=str(folder/"home"),
                       RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0")
            subprocess.run(cmd, check=True, env=env)
            paths = sorted((target/"release/deps").glob("hl-*.node-*.rcgu.o"))
            results[mode] = extract(paths, mode == "workers")
            for path in paths:
                path.unlink()
        return results
