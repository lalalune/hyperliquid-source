#!/usr/bin/env python3
"""Compare six more recording-router copies in node #115 with rebuilt Rust.

As in RE-010-node115-recording-copies, the sources are those of earlier packets with one state
field made 0xb70 bytes longer. Each source keeps the compiler flags of its own packet.
"""
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SPEC = importlib.util.spec_from_file_location("recording_first", ITEMS / "RE-010-node115-recording-copies/verify.py")
first = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(first)
wrappers, base, d, require = first.wrappers, first.base, first.d, first.require
imports, check = base.imports, base.check
DATA, PLT, GOT = first.DATA, first.PLT, first.GOT
LONGER, NAME, OTHER = first.LONGER, first.NAME, "RE-010-node115-" + first.OTHER.removeprefix("RE-010-node115-")

THIN = ["--emit=obj", "--edition", "2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16",
        "-Clto=thin"]
BIN = ["--crate-type", "bin", *THIN]
LIB = ["--crate-type", "rlib", "--edition", "2021", "-Copt-level=3", "-Coverflow-checks=yes"]
VOTE = ["-O", "--edition=2021", "-Coverflow-checks=yes"]
SRC = "../../src/action-dispatch"
# label: (folder, crate root, length of the changed field, added elements, other files, library, flags, crate, cargo crates)
BUILDS = {
    "evm_guard": (NAME.format("fallible-handlers"), "main.rs", "0x3ca0 - 0xb78 - 24", LONGER,
                  ("inner.rs", f"{SRC}/src/dispatch.rs", f"{SRC}/src/classifier.rs", OTHER), ("inner", LIB), BIN,
                  "ad_val_ref", True),
    "sub_account_owner": (NAME.format("user-abstraction"), "main.rs", "0xb78", LONGER, (OTHER,), None, BIN,
                          "ad_val_ref", True),
    "resolve": (f"{SRC}/tests/override_lookup", "native.rs", "0xa18", LONGER, (), None, BIN, "native", False),
    "votes": (NAME.format("recording-copies-2"), "vote.rs", "0xb9a", LONGER, (NAME.format("digest-votes") + "/recovery.rs",),
              ("recovery", ["--crate-type=lib", *VOTE]), [*VOTE, "-Clto=thin", "-Ccodegen-units=16", "--emit=obj"],
              "vote", False),
    "asset_keys": (NAME.format("asset-keys-285c210"), "main.rs", "0xe0", LONGER // 8, (), None,
                   [*BIN, "-Csave-temps", "-Cno-prepopulate-passes", "-Cpasses=function(memcpyopt),default<O3>"],
                   "ak", False),
}

RECOVER, MEMCMP = ("recover", GOT, (0x64e0ad8, 0x1536a90)), ("memcmp", GOT, (0x64dfb50, "memcmp"))
SEARCH = ("binary_search_by", PLT, 0x57f8ff0)
INDEX_LOCATION = 0x6493b30
ERROR = ("drop_in_place", PLT, 0x44e0810)

# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {
    0x58c1870: ("evm_guard", "9evm_guard", [("4send", PLT, 0x55774c0)]),
    0x58c09b0: ("asset_keys", "10asset_keys", [ERROR, ERROR, ("from_iter", PLT, 0x451e890)]),
    0x54edd90: ("sub_account_owner", "9authorize",
                [("4hash", PLT, 0x4717440), ("get_index_of", PLT, 0x3ed25b0), ("anon.", DATA, INDEX_LOCATION),
                 ("panic_bounds_check", GOT, (0x64df620, 0x1680cbf))]),
    0x5862770: ("l1_vote", "6l1vote", [("4hash", PLT, 0x38d2920), RECOVER, ("7tracker", PLT, 0x5afa7f0)]),
    0x5869610: ("abci_vote", "8abcivote", [("4hash", PLT, 0x38d2b00), RECOVER, ("7tracker", PLT, 0x5afadd0)]),
    0x55e9020: ("resolve", "8resolver7resolve", [MEMCMP, SEARCH, SEARCH]),
}


def files(folder, root, length, more, extra):
    """The sources of one build, with one state field made 0xb70 bytes longer."""
    out = {Path(n).name: (ITEMS / (n if "/" in n else f"{folder}/{n}")).read_text() for n in extra}
    text = (ITEMS / folder / root).read_text()
    require(1 <= text.count(f"; {length}]") <= 3, f"{folder} state field")
    text = text.replace(f"; {length}]", f"; {length} + {more:#x}]")
    # This assertion states the unchanged offset.
    out[root] = re.sub(r"(?m)^ *assert!\([^\n]*offset_of!\(Exchange,[^\n]*\n", "", text)
    return out


def compile_sources():
    work = d.ROOT / "work"
    work.mkdir(exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tmp = Path(tmp)
        harness = ITEMS / first.LOGIC
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--locked", "--release", "--offline",
                        "-p", "ad_val_ref"], cwd=harness, check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=str(tmp / "deps")))
        deps = tmp / "deps/release/deps"
        for label, (folder, root, length, more, extra, library, flags, crate, cargo) in BUILDS.items():
            out = tmp / label
            out.mkdir()
            for name, text in files(folder, root, length, more, extra).items():
                (out / name).write_text(text)
            args = []
            if cargo:
                args += ["-L", f"dependency={deps}"]
                for name in ("eq_lib", "indexmap", "tikv_jemallocator"):
                    lib, = deps.glob(f"lib{name}-*.rlib")
                    args += ["--extern", f"{name}={lib}"]
            if library:
                name, options = library
                subprocess.run(["rustc", "+1.95.0", *options, "--crate-name", name, f"{name}.rs"], cwd=out, check=True)
                args += ["--extern", f"{name}=lib{name}.rlib"]
            subprocess.run(["rustc", "+1.95.0", *flags, "--crate-name", crate, "-Awarnings", *args, root],
                           cwd=out, check=True)
            objects = [d.Object(p.read_bytes()) for p in sorted(out.glob(f"{crate}.*.rcgu.o"))
                       if p.read_bytes()[:4] == b"\x7fELF"]
            for row in (r for obj in objects for r in wrappers.functions(objects, obj)):
                rows.append(dict(row, copy="recording", source=f"{folder}/{root}"))
    return rows


def location(objects, label):
    """Keep only the path inside the crate. The full path depends on where cargo is installed."""
    path, line, column = wrapped_location(objects, label)
    return [re.sub(r"^.*/indexmap[^/]*/", "", path), line, column]


def place(frames, names, stubs, start, plan, row):
    count = sum(kind == DATA for _, kind, _ in plan)
    # The node's indexmap is a vendored copy with this statement 65 lines further down. The
    # difference is in the Location record, not in the function.
    require(row["locations"] == [["src/map.rs", 697, 26]] * count, "object location")
    size, line, column = wrappers.struct.unpack("<QII", frames.read(INDEX_LOCATION + 8, 16))
    path = frames.read(frames.image.relative()[INDEX_LOCATION], size).decode()
    require(path.endswith("/indexmap/src/map.rs") and [line, column] == [762, 26], "node location")
    wrappers.LOCATION = [path, line, column]
    return wrapped_place(frames, names, stubs, start, plan, dict(row, locations=[wrappers.LOCATION] * count))


wrapped_location, wrapped_place = wrappers.location, wrappers.place
wrappers.location, wrappers.TARGETS = location, TARGETS
base.HERE, base.TARGETS, base.DEPENDENCY = HERE, TARGETS, {}
base.COPIES = dict.fromkeys(TARGETS, "recording")
base.compile_sources, base.place = compile_sources, place
base.SOURCES = tuple(dict.fromkeys(f"../{n if '/' in n else f'{folder}/{n}'}"
                                   for folder, root, _, _, extra, *_ in BUILDS.values() for n in (root, *extra)))

if __name__ == "__main__":
    base.main()
