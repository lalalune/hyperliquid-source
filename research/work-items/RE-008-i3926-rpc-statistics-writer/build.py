"""Compile the tuple writer with the real RPC report type and two local inlining choices."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
TUPLE = ITEMS / "RE-012-node115-tuple-line-writers/probe"
CONS = ROOT / "src/node115-consensus/src"


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"source drift at {old!r}")
    return text.replace(old, new)


def prepare(out):
    p = out / "probe"
    shutil.copytree(TUPLE, p)
    shutil.copytree(ROOT / "src/node115-base/vendor/chrono-0.4.38", p / "chrono")
    shutil.copytree(ROOT / "src/node-runtime/vendor", p / "vendor")
    # Only change attributes in a temporary copy. Keep panic location coordinates.
    rs = p / "vendor/serde_json-1.0.154/src/ser.rs"
    collect = "fn collect_str<T>(self, value: &T) -> Result<()>"
    lines = rs.read_text(encoding="utf-8").splitlines(keepends=True)
    lines[409] = replace_once(lines[409], collect, "#[inline(never)] " + collect)
    text = "".join(lines)
    head, rest = text.split("pub struct CompactFormatter", 1)
    a = "#[inline]\n    fn begin_array_value<W>"
    head = replace_once(head, a, a.replace("#[inline]", "#[inline(always)]"))
    rs.write_text(head + "pub struct CompactFormatter" + rest, encoding="utf-8")
    source = p / "node/src"
    for name in ("rpc_prefix.rs", "rpc_updates.rs"):
        shutil.copyfile(CONS / name, source / name)
    shutil.copyfile(HERE / "diag.rs", source / "diag.rs")
    lib = source / "lib.rs"
    lib.write_text(lib.read_text(encoding="utf-8") + "\npub mod rpc_prefix;\npub mod rpc_updates;\npub mod diag;\n", encoding="utf-8")
    main = p / "hl/src/main.rs"
    main.write_text(replace_once(main.read_text(encoding="utf-8"), "fn main() {", "fn main() {\n    node::diag::retain();"), encoding="utf-8")
    return p


def deps(out, p):
    target = out / "deps"
    env = dict(os.environ, CARGO_NET_OFFLINE="true")
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "--workspace", "--target-dir", target, "-j3"], cwd=p, env=env, check=True)
    return target / "release/deps"


def rustc(folder):
    args = ["rustc", "+1.95.0", "--edition=2021", "--error-format=short", "-Copt-level=3",
            "-Coverflow-checks=yes", "-Crelocation-model=pie", "-Cllvm-args=-threads=2",
            f"-Ldependency={folder}"]
    for name in ("base", "chrono", "serde", "serde_json", "tikv_jemallocator"):
        lib, = folder.glob(f"lib{name}-*.rlib")
        args.extend(["--extern", f"{name}={lib}"])
    return args


def link(p, folder, out, *, tests=False):
    out.mkdir()
    args = rustc(folder)
    subprocess.run([*args, "--crate-name=node", "--crate-type=rlib", "-Clinker-plugin-lto",
                    "-Ccodegen-units=1", "--out-dir", out, "node/src/lib.rs"], cwd=p, check=True)
    job = ["--test", HERE / "check.rs"] if tests else ["hl/src/main.rs"]
    subprocess.run([*args, "--crate-name=hl", "-Clto=thin", "-Csave-temps",
                    "--extern", f"node={out}/libnode.rlib", "--out-dir", out, *job], cwd=p, check=True)
    if tests:
        subprocess.run([out / "hl", "--test-threads=1", "--nocapture"], cwd=out, check=True)


def clock(p, folder, out):
    """Separate four-unit build. Expose file, flush and put calls as in the earlier clocked packet."""
    out.mkdir()
    shutil.copytree(p / "base/src", out / "base")
    for name in ("diag.rs", "rpc_prefix.rs", "rpc_updates.rs"):
        shutil.copyfile(p / "node/src" / name, out / name)
    shutil.copyfile(HERE / "clock.rs", out / "clock.rs")
    # Adapt the generic flush model in RE-008-node115-event-writer/join.py.
    records = out / "base/records.rs"
    text = records.read_text(encoding="utf-8")
    for before, after in (
        ("pub fn put<T", "#[inline(never)]\npub fn put<T"),
        ("    pub fn write<T", "    #[inline(always)]\n    pub fn write<T"),
        ("fn file(", "fn file<T>("),
        ("self.file().write_all", "self.file::<File>().write_all"),
        ("self.file().flush()", "self.file::<T>().flush()"),
        ("liner.flush()", "liner.flush::<T>()"),
        ("                self.flush();", "                self.flush::<T>();"),
    ):
        text = replace_once(text, before, after)
    text = text.replace("    pub fn flush(", "    #[inline(always)]\n    pub fn flush<T>(")
    records.write_text(text.replace("self.flush();", "self.flush::<File>();"), encoding="utf-8")
    args = rustc(folder)
    i = next(i for i, s in enumerate(args) if s.startswith("base="))
    itoa, = folder.glob("libitoa-*.rlib")
    args[i] = f"itoa={itoa}"
    subprocess.run([*args, "--crate-name=base", "--crate-type=rlib", "-Ccodegen-units=16",
                    "-Clinker-plugin-lto", "base/lib.rs"], cwd=out, check=True)
    subprocess.run([*args, "--extern", "base=libbase.rlib", "--crate-name=probe",
                    "--crate-type=cdylib", "--emit=obj", "-Clto=thin", "-Csave-temps",
                    "-Ccodegen-units=4", "-Cllvm-args=-inline-threshold=225", "clock.rs"],
                   cwd=out, check=True)


def alternatives(p, folder, out):
    """Compile both negative variants. Neither of their executables is run."""
    import proof
    baseline = [bytes.fromhex(s[9:]) for s in (proof.prior.HERE / "offline.log").read_text(encoding="utf-8").splitlines()
                if s.startswith("compiler ")]
    src = p / "node/src/diag.rs"
    old = src.read_text(encoding="utf-8")
    flat = replace_once(old, "(Title, (Pair, Pair))", "(Title, Pair, Pair)")
    flat = replace_once(flat, "(Title(name), (tx, block))", "(Title(name), tx, block)")
    fixed = replace_once(old, "Vec::with_capacity(n)", "Vec::with_capacity(128)")
    fixed = replace_once(fixed, "fn buffer(n:", "fn buffer(_n:")
    try:
        for label, text in (("flat", flat), ("fixed", fixed)):
            src.write_text(text, encoding="utf-8")
            d = out / label
            link(p, folder, d)
            obj, funcs = proof.prior.functions(d)
            name, = [n for n in funcs if "4diag8write_at" in n]
            writer, = [proof.symbol(n) for _, n in proof.prior.relocations(obj, funcs[name])
                       if "records3put" in n]
            b = funcs[writer].data()
            print("control", label, len(b), proof.digest(b))
            proof.require(len(b) == {"flat": 951, "fixed": 1132}[label], f"{label} extent")
            if label == "fixed":
                proof.require(b == baseline[0], "old row did not return")
    finally:
        src.write_text(old, encoding="utf-8")

    # Restore the default array-value inlining policy, keeping all other
    # inputs including collect_str and the stock itoa source identical.
    rs = p / "vendor/serde_json-1.0.154/src/ser.rs"
    old = rs.read_text(encoding="utf-8")
    attr = "#[inline(always)]\n    fn begin_array_value<W>"
    try:
        rs.write_text(replace_once(old, attr, attr.replace("#[inline(always)]", "#[inline]")), encoding="utf-8")
        folder = deps(out, p)
        d = out / "default-array"
        link(p, folder, d)
        obj, funcs = proof.prior.functions(d)
        elem, = [s for n, s in funcs.items() if "17serialize_element" in n and s.data_size == 582]
        b = elem.data()
        proof.require(b == baseline[1], "old element did not return")
        mask = {j for r, _ in proof.prior.relocations(obj, elem)
                for j in range(r["r_offset"], r["r_offset"]+4)}
        bad = [i for i, (x, y) in enumerate(zip(b, proof.prior.body(proof.PAIR), strict=True))
               if i not in mask and x != y]
        proof.require(bad == [*range(31, 35), *range(64, 71)], "load-order control")
        print("control default array", len(b), proof.digest(b), bad)
    finally:
        rs.write_text(old, encoding="utf-8")


def main():
    import proof
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", action="store_true")
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        p = prepare(out)
        libs = deps(out, p)
        clock(p, libs, out / "clock")
        wrapper, metadata = proof.clock(out / "clock")
        link(p, libs, out / "tested", tests=True)
        bodies, records = proof.inspect(out / "tested")
        if args.repeat:
            link(p, libs, out / "repeat")
            proof.require((bodies, records) == proof.inspect(out / "repeat"), "independent link")
            print("second link agrees")
        if args.controls:
            alternatives(p, libs, out)
    metadata["source_offset"] = len(bodies)
    records["clocked"] = metadata
    doc = (json.dumps(records, indent=2) + "\n").encode()
    for name, data in (("bodies.bin", bodies + wrapper), ("records.json", doc)):
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        proof.require(path.read_bytes() == data, f"compiler drift in {name}")
        print(proof.digest(data), name)


if __name__ == "__main__":
    main()
