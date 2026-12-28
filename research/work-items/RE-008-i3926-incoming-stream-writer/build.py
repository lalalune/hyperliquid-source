"""RE-008 #3926. Rebuild only in a new workspace below work/."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-008-i3926-rpc-statistics-writer"
SPEC = importlib.util.spec_from_file_location("rpc_build", BASE / "build.py")
tools = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tools)
DSE = ["-Cllvm-args=-dse-memoryssa-walklimit=256"]


def prepare(out):
    p = out / "probe"
    shutil.copytree(tools.TUPLE, p)
    shutil.copytree(ROOT / "src/node115-base/vendor/chrono-0.4.38", p / "chrono")
    shutil.copytree(ROOT / "src/node-runtime/vendor", p / "vendor")
    # Retain both users of the socket formatter as separate line writers.
    records = p / "base/src/records.rs"
    text = tools.replace_once(records.read_text(encoding="utf-8"), "pub fn put<T", "#[inline(never)] pub fn put<T")
    records.write_text(tools.replace_once(text, "pub fn write<T", "#[inline(always)] pub fn write<T"), encoding="utf-8")
    return p


def specialize(p):
    # Add methods to private build copies. Do not replace existing method
    # bodies. Both insertions follow the observed source locations in those files.
    core = p / "vendor/serde_core-1.0.229/src/ser/mod.rs"
    compact = p / "vendor/serde_json-1.0.154/src/ser.rs"
    marker = "    /// Finish serializing a tuple."
    text = (HERE / "project.rs").read_text(encoding="utf-8")
    core.write_text(tools.replace_once(core.read_text(encoding="utf-8"), marker, text + "\n" + marker), encoding="utf-8")
    lines = compact.read_text(encoding="utf-8").splitlines(keepends=True)
    lines[409] = tools.replace_once(lines[409], "fn collect_str<T>", "#[inline(never)] fn collect_str<T>")
    start = next(i for i, line in enumerate(lines) if "ser::SerializeTuple for Compound" in line)
    marker = next(i for i in range(start, len(lines)) if "SerializeSeq::serialize_element" in lines[i])
    if lines[marker+2].strip():
        raise ValueError("serde_json source drift")
    lines[marker+2] = (HERE / "compact.rs").read_text(encoding="utf-8")
    compact.write_text("".join(lines), encoding="utf-8")


def hex_library(deps, dest):
    # Use the licensed implementation behind the observed GOT slot. Expose
    # its existing formatter to the probe without moving its source lines.
    src = ROOT / "src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0/src"
    dest.mkdir()
    shutil.copytree(src, dest / "src")
    path = dest / "src/serialize.rs"
    path.write_text(tools.replace_once(path.read_text(encoding="utf-8"), "fn to_hex_raw<'a>", "pub fn to_hex_raw<'a>"), encoding="utf-8")
    serde, = deps.glob("libserde-*.rlib")
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib",
                    "--crate-name=impl_serde", "-Copt-level=3", "-Coverflow-checks=yes",
                    "-Ccodegen-units=16", "-Clinker-plugin-lto", "--cfg", 'feature="std"',
                    f"-Ldependency={deps}", "--extern", f"serde={serde}", "src/lib.rs"],
                   cwd=dest, check=True)
    return [f"-Ldependency={dest}", "--extern", f"impl_serde={dest}/libimpl_serde.rlib"]


def link(p, deps, extra, dest, *, tests=False, ordinary=False, dse=True, short=False):
    dest.mkdir()
    src = dest / "src"
    shutil.copytree(p / "node/src", src)
    lib = src / "lib.rs"
    lib.write_text(lib.read_text(encoding="utf-8") + "\npub mod diag;\n", encoding="utf-8")
    program = (HERE / "stream.rs").read_text(encoding="utf-8")
    if short:
        program = program.replace("u8; 32]", "u8; 31]").replace("0u8; 66]", "0u8; 64]")
    (src / "diag.rs").write_text(program, encoding="utf-8")
    main = (p / "hl/src/main.rs").read_text(encoding="utf-8")
    (dest / "main.rs").write_text(tools.replace_once(
        main, "fn main() {", "fn main() {\n    node::diag::retain();"), encoding="utf-8")
    common = tools.rustc(deps) + extra + (DSE if dse else [])
    flags = ["--cfg", "ordinary"] if ordinary else []
    subprocess.run([*common, "--crate-name=node", "--crate-type=rlib", "-Clinker-plugin-lto",
                    "-Ccodegen-units=1", *flags, "src/lib.rs"], cwd=dest, check=True)
    job = ["--test", HERE / "check.rs"] if tests else ["main.rs"]
    subprocess.run([*common, "--crate-name=hl", "-Clto=thin", "-Csave-temps",
                    "--extern=node=libnode.rlib", *job], cwd=dest, check=True)
    if tests:
        subprocess.run([dest / "hl", "--test-threads=1", "--nocapture"], cwd=dest, check=True)


def clock(deps, extra, dest):
    """Same generic flush boundaries as the RPC statistics caller."""
    dest.mkdir()
    for name in ("clock.rs", "stream.rs"):
        shutil.copyfile(HERE / name, dest / name)
    shutil.copytree(tools.TUPLE / "base/src", dest / "base")
    records = dest / "base/records.rs"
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
        text = tools.replace_once(text, before, after)
    text = text.replace("    pub fn flush(", "    #[inline(always)]\n    pub fn flush<T>(")
    records.write_text(text.replace("self.flush();", "self.flush::<File>();"), encoding="utf-8")
    args = tools.rustc(deps) + extra
    i = next(i for i, s in enumerate(args) if s.startswith("base="))
    itoa, = deps.glob("libitoa-*.rlib")
    args[i] = f"itoa={itoa}"
    subprocess.run([*args, "--crate-name=base", "--crate-type=rlib", "-Ccodegen-units=16",
                    "-Clinker-plugin-lto", "base/lib.rs"], cwd=dest, check=True)
    subprocess.run([*args, "--extern", "base=libbase.rlib", "--crate-name=probe",
                    "--crate-type=cdylib", "--emit=obj", "-Clto=thin", "-Csave-temps",
                    "-Ccodegen-units=8", "-Cllvm-args=-inline-threshold=225", "clock.rs"],
                   cwd=dest, check=True)


def check_controls(p, deps, extra, out, proof):
    """Hold the row inputs constant except for the explicit width control."""
    for label, cfg in (("ordinary", {"ordinary": True}), ("walk", {"dse": False}),
                       ("short", {"short": True})):
        d = out / label
        link(p, deps, extra, d, **cfg)
        obj, funcs, name = proof.locate(d, "4diag8write_at")
        sec = funcs[name]
        raw = sec.data()
        refs = list(proof.r.relocations(obj, sec))
        off, = [r["r_offset"] for r, symbol in refs if "10to_hex_raw" in symbol]
        width = 31 if label == "short" else 32
        args = bytes.fromhex("be40000000b91f0000004531c0ff15" if width == 31
                             else "be42000000b9200000004531c0ff15")
        proof.require(raw[off-15:off] == args, "hex width control")
        print("control", label, len(raw), proof.r.sha(raw), "hex arguments", args.hex())
        if label == "ordinary":
            mask = {j for rel, _ in refs for j in range(rel["r_offset"], rel["r_offset"]+4)}
            diff = [i for i, (a, b) in enumerate(zip(raw, proof.r.body(proof.ROW), strict=True))
                    if a != b and i not in mask]
            proof.require(diff == list(range(332, 352)), "key address scheduling")
            print("ordinary projection differences", diff)
        elif label == "walk":
            proof.require(len(raw) == 1245 and raw[0xDD:0xE4] == bytes.fromhex("66c74424200001"),
                          "initial compound state")
        else:
            proof.require(len(raw) == 1236, "short key extent")


def main():
    import match as proof
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", action="store_true")
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    proof.callers()
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        p = prepare(out)
        print("Standard Serde, fixed-clock and rollover tests", flush=True)
        deps = tools.deps(out, p)
        extra = hex_library(deps, out / "initial-hex")
        stock = out / "standard"
        link(p, deps, extra, stock, tests=True, ordinary=True)
        specialize(p)
        print("Projected field, same tests", flush=True)
        deps = tools.deps(out, p)
        extra = hex_library(deps, out / "projected-hex")
        clock(deps, extra, out / "clock")
        wrapper = proof.clock(out / "clock")
        tested = out / "tested"
        link(p, deps, extra, tested, tests=True)
        for name in ("rows.jsonl", "escaped.jsonl"):
            data = (tested / name).read_bytes()
            proof.require(data == (stock / name).read_bytes(), "standard serializer differs")
            print("identical", name, len(data), proof.r.sha(data))
        body, report = proof.inspect(tested)
        if args.repeat:
            link(p, deps, extra, out / "repeat")
            proof.require((body, report) == proof.inspect(out / "repeat"), "second link")
            print("retained link agrees with test")
        if args.controls:
            check_controls(p, deps, extra, out, proof)
    report["clocked"] = wrapper
    doc = (json.dumps(report, indent=2) + "\n").encode()
    for name, data in (("row.bin", body), ("records.json", doc)):
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        proof.require(path.read_bytes() == data, f"compiler drift in {name}")
        print(proof.r.sha(data), name)


if __name__ == "__main__":
    main()
