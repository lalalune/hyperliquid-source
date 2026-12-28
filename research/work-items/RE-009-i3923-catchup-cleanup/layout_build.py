# SPDX-License-Identifier: MIT
"""Offline compiler part of #3923. Does not open the capture or run a probe."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from layout_backend import Backend, require
from layout_schedule import STEPS, check_sources, schedule

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent / "RE-009-i3923-catchup-selector-115"
sys.path.insert(0, str(PRIOR))
sys.path.insert(0, str(ROOT / "tools"))
import build  # noqa: E402
from thread_probe import FLAGS, MAINT  # noqa: E402
import unwind_compare_115 as unwind  # noqa: E402

HUB = ROOT / "src/node115-db/rocksdb-checkpoint/Cargo.toml"
SYMBOL = "8selector17h"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def hub_library(target):
    env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_INCREMENTAL="0",
               CARGO_PROFILE_RELEASE_LTO="thin", CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="true",
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16")
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "--lib",
                    "--manifest-path", HUB, "--target-dir", target, "--message-format", "short",
                    "--config", "profile.release.package.node115-rocksdb-checkpoint.codegen-units=5"],
                   cwd=ROOT, check=True, env=env)
    lib = target / "release/libnode115_rocksdb_checkpoint.rlib"
    require(lib.is_file(), "NativeHub rlib")
    return lib


def projection():
    # Both insert arms check the occupied slot through get_mut. Preserve
    # the previous value on replacement and validate a newly inserted row.
    root, model = build.sources(natural=True)
    model = build.replace(model, "entry.insert(value);", "entry.insert_entry(value).get_mut();")
    choose = "let k = match self.0.iter().nth_back(49) { Some((k, _)) => *k, None => return };"
    assign = "self.0 = self.0.split_off(&k);"
    i = root.index(choose)
    j = root.index(assign, i) + len(assign)
    require(root[i:j].split() == (choose + " " + assign).split(), "history source")
    root = root[:i] + """let choice = self.0.iter().rev().nth(49);
            if let Some((&k, _)) = choice {
                let tail = self.0.split_off(&k);
                if let L1Map::Small(_) = self.0 {
                    self.0 = tail;
                    return;
                }
                self.0 = tail;
            }""" + root[j:]
    root = build.replace(root, "    let callback = move || unsafe { maintain(db, daily_tar) };",
                         "    let launch = move || { maintenance::spawn::launch(db, daily_tar); };")
    root = build.replace(root, "std::thread::spawn(callback);", "launch();")
    root = build.replace(root, "    black_box(use_spawn as *const ());",
                         "    black_box(use_spawn as fn());\n    retain();")
    driver = (MAINT / "thread.rs").read_text().split('include!("alloc.rs");')[1]
    driver = build.replace(driver, "use engine::{*,", "use maintenance::{other,")
    root += build.replace(driver, "pub fn entry()", "pub fn retain()")
    return root, model


def sources(path, hub):
    # Adapt the launcher experiment in the adjacent thread_probe.py.
    # Keep the two separate consumers for Arc specialization checks.
    up = (MAINT / "up.rs").read_text()
    if hub:
        up = build.replace(up, "pub struct Shared { pub a: String, pub b: Vec<u64> }",
                           "pub use node115_rocksdb_checkpoint::NativeHub as Shared;")
    front = build.replace((build.SELECTOR / "up.rs").read_text(),
                          "pub struct Db {\n    root: String,\n    db: Vec<u64>,\n}",
                          "pub use core_up::Shared as Db;")
    engine = build.replace((MAINT / "engine.rs").read_text(),
                           "        std::thread::spawn(move || maintain(shared, flag));", """
        std::thread::spawn(task(shared, flag));
    }
    #[unsafe(no_mangle)]
    pub fn launch(shared: Arc<Shared>, flag: bool) -> std::thread::JoinHandle<()> {
        std::thread::spawn(task(shared, flag))
    }
    #[inline(always)]
    pub fn task(shared: Arc<Shared>, flag: bool) -> impl FnOnce() + Send + 'static {
        move || maintain(shared, flag)""")
    root, model = projection()
    for name, text in (("end_root", root.replace("../../RE-009-", str(build.ITEMS) + "/RE-009-")),
                       ("l1_map", model), ("engine", engine), ("up", up), ("front", front)):
        (path / (name + ".rs")).write_text(text)


def compile_all(path, lib, units):
    sources(path, lib is not None)
    flags = [*FLAGS, f"--remap-path-prefix={ROOT}=repo", f"--remap-path-prefix={path}=selector"]
    if lib:
        flags += ["-L", f"dependency={lib.parent}/deps", "--extern", f"node115_rocksdb_checkpoint={lib}"]

    def rlib(name, count, *extra):
        out = path / f"lib{name}.rlib"
        subprocess.run([*flags, "--crate-type=rlib", "--crate-name", name, f"-Ccodegen-units={count}",
                        *extra, "-o", out, path / f"{name}.rs"], cwd=path, check=True)
        return str(out)

    up = rlib("up", units)
    front = rlib("front", 16, "--extern", "core_up=" + up)
    engine = rlib("engine", 2, "--extern", "up=" + up, "-Csave-temps",
                  "-Cllvm-args=-force-attribute=launch:alwaysinline")
    # Use the earlier compiler symbols. No node operands or supplied
    # iteration counts. Leave the register allocator at its default.
    control = json.loads((PRIOR / "controls.json").read_bytes())["inline_drop"]
    natural = json.loads((PRIOR / "natural.json").read_bytes())["objects"]
    ref, = [v for k, v in natural.items() if SYMBOL in k]
    trees = {n for _, _, _, n in ref["fields"] if "btree..map..Iter" in n and "9next_back17h" in n}
    require(len(trees) == len(control["inline_drops"]) == 2, "map specializations")
    opts = [f"-Cllvm-args=-force-attribute={name}:noinline" for name in sorted(trees)]
    opts += [f"-Cllvm-args=-force-attribute={name}:alwaysinline" for name in control["inline_drops"]]
    opts.append(f"-Cllvm-args=-force-attribute={control['thread']}:nounwind")
    subprocess.run([*flags, "--extern", "up=" + front, "--extern", "maintenance=" + engine,
                    "-L", path, "--crate-type=staticlib", "--crate-name=end_root", "-Ccodegen-units=16",
                    *opts, "-Clto=thin", "-Crelocation-model=pie", "-Csave-temps", "--out-dir", path,
                    path / "end_root.rs"], cwd=path, check=True)


def function(path):
    obj = unwind.Object(path.read_bytes())
    for names, section, at, size in obj.functions():
        if any(SYMBOL in name for name in names):
            data, = [v for k, v in build.extract([path]).items() if SYMBOL in k]
            frame = obj.frame(section, at)
            require(obj.body(section, at, size)[0] == data[0] and frame["range"] == size, "selector FDE")
            return data, frame
    return None


def generate(path, backend, controls):
    (ordinary, source), = [(f, r) for f in path.glob("end_root.end_root*.rcgu.o") if (r := function(f))]
    modules = [backend.convert(f.read_bytes()) for f in path.glob("*engine*.rcgu.no-opt.bc")
               if not f.name.startswith("end_root.")]
    early, = [m for m in modules if "define void @launch(" in m]
    imported = backend.convert(ordinary.with_suffix(".thin-lto-after-import.bc").read_bytes())
    module = backend.convert(ordinary.with_suffix(".thin-lto-after-pm.bc").read_bytes())
    check_sources(early, imported)
    (body, fields), frame = source
    print(path.name, "Rust", len(body), digest(body), len(fields), flush=True)
    direct = path / "repeated.o"
    direct.write_bytes(backend.convert(module, ordinary))
    (same, repeat_fields), repeated = function(direct)
    require(body == same and fields == repeat_fields, "ordinary bytes and relocations")
    require(frame["sites"] == repeated["sites"] and unwind.cause(frame, repeated) in ("equal", "padding"),
            "ordinary unwind")
    (path / "original.txt").write_text(ordinary.name + "\n")
    for omit in [None, *(STEPS if controls else ())]:
        out = path / ("scheduled.o" if omit is None else f"without-{omit}.o")
        out.write_bytes(backend.convert(schedule(module, omit), ordinary))
        (code, rels), _ = function(out)
        print(path.name, out.name, len(code), digest(code), len(rels), flush=True)


def main():
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path, help="new scratch directory")
    parser.add_argument("--target-dir", type=Path, help="optional offline Cargo build cache")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir()
    lib = hub_library(args.target_dir.resolve() if args.target_dir else output / "cargo")
    backend = Backend()
    try:
        for name, dep, count in (("hub", lib, 4), ("eight", lib, 8), ("vector", None, 16)):
            path = output / name
            path.mkdir()
            compile_all(path, dep, count)
            generate(path, backend, name == "hub")
    finally:
        backend.close()


if __name__ == "__main__":
    main()
