"""RE-010 #3924. Complete direct and timed router FDEs from Rust."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-010-node115-dispatch-switches-aligned"
SPEC = importlib.util.spec_from_file_location("aligned", BASE / "verify.py")
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)
require = d.require
NAMES = ("direct", "timed")


def source():
    original = (BASE / "dispatch_aligned.rs").read_text()
    start = original.index("                (if c.mode() == 3 {", original.index("Action::CUserModify(v) => {"))
    end = original.index("\n            }\n            Action::ReassessFees", start)
    return (original[:start] + "                modify(c, user, v)" + original[end:]
            + "\n" + (HERE / "modify.rs").read_text())


def build(text, tests):
    rust = ["rustc", "+1.95.0", *d.FLAGS]
    with tempfile.TemporaryDirectory(dir=d.ROOT / "work") as tmp:
        path = Path(tmp)
        for file in ("slots.rs", "roots.rs", "cases.rs"):
            (path / file).write_bytes((BASE / file).read_bytes())
        (path / "dispatch_aligned.rs").write_text(text)
        subprocess.run([*rust, "--crate-type=rlib", "slots.rs", "-o", "libslots.rlib"], cwd=path, check=True)
        args = [*rust, "--extern", "slots=libslots.rlib", "roots.rs"]
        subprocess.run([*args, "--crate-type=bin", "--emit=obj", "-o", "roots.o"], cwd=path, check=True)
        if tests:
            subprocess.run([*args, "--test", "-o", "cases"], cwd=path, check=True)
            subprocess.run(["./cases", "--test-threads=1"], cwd=path, check=True)
        return d.Object((path / "roots.o").read_bytes())


def check(name, body, target, refs, jumps, prior):
    base, _, size = d.SWITCHES[name]
    require(len(body) == len(target) == size, "body extent")
    require(jumps == prior["jumps"], "arm destinations")
    require(refs == prior["relocations"], "changed bindings")
    d.check_operands(name, target, refs)
    placed = bytearray(body)
    for r in refs:
        off = r["offset"]
        require(body[off:off+4] == bytes(4), "object operand")
        struct.pack_into("<i", placed, off, int(r["target_va"], 16) + r["addend"] - base - off)
    require(placed == target, "placed router")
    metrics = d.compare(body, target, refs)
    require(metrics["relocation_qualified"], "non-relocation difference")
    return metrics


def run(write=False):
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).splitlines()
    require("release: 1.95.0" in version and "LLVM version: 22.1.2" in version, "toolchain")
    print(*version, sep="\n", flush=True)
    node = d.read_target(d.NODE.read_bytes())
    print("node115", d.SHA, flush=True)
    old = d.Object(d.compile_roots(run_tests=False))
    text = source()
    first, second = build(text, True), build(text, False)
    raw, records = bytearray(), []
    for name in NAMES:
        # Redo the previous 92-arm walk and binding checks on a fresh baseline.
        prior, before, rows = d.switch(node, old, name, 0)
        prior["jumps"] = old.function(name)[2]
        symbol, body, jumps, refs = first.function(name)
        require(first.function(name) == second.function(name), "nondeterministic build")
        require(symbol == prior["source_symbol"] and len(rows) == 92, "root or switch size")
        for r, binding in zip(refs, prior["relocations"], strict=True):
            r["target_va"] = binding["target_va"]
        pc, = [off for off, k, label, add in first.relocations(".eh_frame")
               if (k, label, add) == (2, ".text." + symbol, 0)]
        size, = struct.unpack_from("<I", first.data[".eh_frame"], pc + 4)
        start, end = prior["start"], prior["end"]
        require(len(body) == size == end - start, "unwind extent")
        pos = prior["file_offset"]
        target = node.blob[pos:pos+size]
        metrics = check(name, body, target, refs, jumps, prior)
        changes = [i for i, (x, y) in enumerate(zip(before, body, strict=True)) if x != y]
        require(changes == d.POLARITY_DIFF_OFFSETS[name], "unexpected change from aligned build")
        records.append(dict(name=name, start=start, end=end, source_symbol=symbol,
                            target_body_sha256=d.digest(target), source_body_sha256=d.digest(body),
                            source_offset=len(raw), source_bytes=len(body), table_va=prior["table_va"],
                            jumps=jumps, relocations=refs, comparison=metrics,
                            prior_sha256=d.digest(before), changed_offsets=changes))
        raw.extend(body)
        print(f"{name} {start:#x}..{end:#x}: {metrics['raw_equal_bytes']}/{size} raw, "
              f"{metrics['equal_non_relocation_bytes']} equal outside {len(refs)} checked fields, "
              f"92 table entries, placed SHA-256 {d.digest(target)}")
    inputs = {f: d.digest((BASE / f).read_bytes()) for f in
              ("roots.rs", "slots.rs", "cases.rs", "dispatch_aligned.rs", "verify.py")}
    result = dict(target_sha256=d.SHA, rustc=version, flags=d.FLAGS, baseline=inputs,
                  compiled_dispatch_sha256=d.digest(text.encode()), records=records)
    for file, value in (("records.json", json.dumps(result, indent=2, sort_keys=True) + "\n"),
                        ("rebuilt.hex", "\n".join(raw[i:i+64].hex() for i in range(0, len(raw), 64)) + "\n")):
        if write:
            (HERE / file).write_text(value)
        else:
            require((HERE / file).read_text() == value, file)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    run(parser.parse_args().write)
