# SPDX-License-Identifier: MIT
"""Build a normal Rust object, a scheduled one and an inspection-only link."""
import os
from pathlib import Path
import subprocess

import stage
from stage import need
from backend import Backend
from schedule import schedule
import unwind_compare_115 as uw


def single_copy(files):
    data, = {p.read_bytes() for p in files}
    return data


def reply(obj):
    fn, = [f for f in obj.functions() if any("7Context5reply17" in n for n in f[0])]
    return fn


def signature(data):
    obj = uw.Object(data)
    names, section, start, size = reply(obj)
    code = obj.section(section)[start:start + size]
    fields = [(k - start, kind, addend) for k, (kind, _, addend)
              in sorted(obj.relocations(section).items()) if start <= k < start + size]
    return code, fields, obj.frame(section, start)


def compile_probe(out, controls):
    v = stage.caller.load("gossip-rpc")
    graph = stage.prepare(out, v)
    target = out / "target"
    arch = "x86_64-unknown-linux-gnu"
    dest = target / arch / "release"
    env = {k: val for k, val in os.environ.items()
           if not k.startswith(("CARGO_PROFILE", "CARGO_ENCODED", "RUSTFLAGS"))}
    env.update(CARGO_HOME=str(out / "home"), CARGO_NET_OFFLINE="true",
               CARGO_INCREMENTAL="0", RUSTFLAGS=v.RUSTFLAGS)
    args = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
            "--manifest-path", str(graph / "Cargo.toml"), "--target", arch,
            "--target-dir", str(target), "--message-format", "short"]
    unit_args = args + ["-p", "node", "--lib", "--", "-Ccodegen-units=1",
                        "-Clinker-plugin-lto=no", "-Clto=off", "--emit=obj,llvm-ir"]
    subprocess.run(unit_args, check=True, env=env)
    deps = dest / "deps"
    # -Csave-temps can preserve a second copy under its CGU name.
    rust = single_copy(deps.glob("node-*.o"))
    ir = single_copy(deps.glob("node-*.ll")).decode()
    backend = Backend()
    try:
        baseline = backend.lower(ir)
        need(signature(rust) == signature(baseline), "unscheduled LLVM changed Rust output")
        scheduled = backend.lower(schedule(ir))
        negatives = {}
        if controls:
            for key in ("span", "addresses", "edge", "order"):
                negatives[key] = backend.lower(schedule(ir, omit=key))
    finally:
        backend.close()

    if controls:
        # An equivalent Rust borrow is a useful close negative control.
        # It selects an array first, then loads the selected round.
        path = graph / "node/messages.rs"
        original = path.read_text()
        sibling = stage.one(original, "=> c.rounds[2],", "=> &c.rounds,")
        sibling = stage.one(sibling, "=> extra.as_ref().unwrap_or(&tc.high_qc).rounds[2],",
                            "=> &extra.as_ref().unwrap_or(&tc.high_qc).rounds,")
        sibling = stage.one(sibling, "};\n        if start <= lower", "}[2];\n        if start <= lower")
        try:
            path.write_text(sibling)
            subprocess.run(unit_args, check=True, env=env)
            negatives["borrow"] = single_copy(deps.glob("node-*.o"))
        finally:
            path.write_text(original)

    # Give this object a single exported Rust entry. The final linker
    # discards unreachable sections. Preserve the original frame records.
    obj = uw.Object(scheduled)
    name, = reply(obj)[0]
    full, small = out / "scheduled.o", out / "unit.o"
    full.write_bytes(scheduled)
    subprocess.run(["objcopy", "-G", name, "-G", "DW.ref.rust_eh_personality", full, small], check=True)
    retained = small.read_bytes()
    need(signature(retained) == signature(scheduled), "partial link changed reply")
    stage.forward(graph, name)
    subprocess.run(args + ["--bin", "gossip-rpc", "--", f"-Clink-arg={small}"],
                   check=True, env=env)
    return v, v.Elf(dest / v.CRATE), rust, scheduled, negatives
