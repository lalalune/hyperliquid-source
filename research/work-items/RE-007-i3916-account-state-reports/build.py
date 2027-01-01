"""Build stock and projected account reports against the offline tuple workspace."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
QUERY = HERE.parent / "RE-008-i3926-query-writers"
spec = importlib.util.spec_from_file_location("account_compiler", QUERY / "build.py")
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
tools = q.tools

def specialize(p, *, prepare_tag=True):
    """Edits are limited to the private build tree and the compact JSON path."""
    root = p / "vendor"
    trait = root / "serde_core-1.0.229/src/ser/mod.rs"
    text = tools.replace_once(trait.read_text(encoding="utf-8"), "    fn collect_seq<I>", "    #[inline(never)] fn collect_seq<I>")
    begin = text.index("\n}", text.index("pub trait Serialize {"))
    extra = """
    /// Prepare a value after writing the key in this probe's JSON object.
    #[inline(always)]
    fn append_value<M: SerializeMap + ?Sized>(&self, map: &mut M) -> Result<(), M::Error> {
        map.serialize_value(self)
    }"""
    trait.write_text(text[:begin]+extra+text[begin:], encoding="utf-8")
    if prepare_tag:
        private = root / "serde-1.0.229/src/private/ser.rs"
        mark = "impl Serialize for AdjacentlyTaggedEnumVariant {"
        private.write_text(tools.replace_once(private.read_text(encoding="utf-8"), mark, mark + """
    #[inline(always)]
    fn append_value<M: SerializeMap + ?Sized>(&self, map: &mut M) -> Result<(), M::Error> {
        map.serialize_value(self.variant_name)
    }"""), encoding="utf-8")
    path = root / "serde_json-1.0.154/src/ser.rs"
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    for number, marker in (
        (135, "serialize_u32"), (142, "serialize_u64"), (233, "serialize_newtype_variant"),
        (321, "serialize_tuple_variant"), (491, "serialize_element"),
        (560, "serialize_field"), (582, "serialize_field"), (620, "serialize_key"),
        (646, "serialize_value"), (692, "serialize_field"), (738, "serialize_field"),
        (1644, "write_u32"), (1655, "write_u64"),
    ):
        if "fn " + marker not in lines[number-1]:
            raise ValueError(f"compact serializer source drift at {number}")
        lines[number-2] = tools.replace_once(lines[number-2], "#[inline]", "#[inline(always)]")
    lines[409] = tools.replace_once(lines[409], "fn collect_str<T>", "#[inline(never)] fn collect_str<T>")
    # Only serde_json's compound encoder selects these projections. Preserve
    # the coordinates of the serializer's panic locations.
    if lines[666].strip() or "fn end(" not in lines[668]:
        raise ValueError("unexpected end of SerializeMap")
    if lines[61].strip():
        raise ValueError("unexpected include position")
    lines[61] = 'include!("account_entry.rs");\n'
    lines[666] = '    account_entry!();\n'
    path.write_text("".join(lines), encoding="utf-8")
    path.with_name("account_entry.rs").write_text("""
macro_rules! account_entry {
    () => {
        #[inline(never)]
        fn serialize_entry<K, V>(&mut self, key: &K, value: &V) -> Result<()>
        where
            K: ?Sized + Serialize,
            V: ?Sized + Serialize,
        {
            ser::SerializeMap::serialize_key(self, key)?;
            value.append_value(self)
        }
    };
}
""", encoding="utf-8")


def integer_calls(p):
    # Keep the original arithmetic, tables and invocation line numbers.
    # The two numeric widths used by the node have their own calls.
    path = p / "itoa-1.0.11/src/lib.rs"
    text = path.read_text(encoding="utf-8")
    begin = text.index("macro_rules! impl_Integer {")
    end = text.index("macro_rules! impl_Integer128")
    block = tools.replace_once(text[begin:end], "=> $t:ident", "=> $t:ident [$hint:meta]")
    block = tools.replace_once(block, "            #[inline]", "            #[$hint]")

    def hint(match):
        return match[0]+(" [inline(never)]" if match[0] in ("u32", "u64") else " [inline]")

    block = re.sub(r"(?<= => )([iu](?:8|16|32|64|size))\b", hint, block)
    if block.count("[inline(never)]") != 2:
        raise ValueError("two integer widths")
    path.write_text(text[:begin]+block+text[end:], encoding="utf-8")


def dependencies(out, probe, prepared):
    if not prepared:
        return tools.deps(out, probe)
    wrapper = out / "place_itoa.py"
    wrapper.write_text("""#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
if "--crate-name" in args and args[args.index("--crate-name")+1] == "itoa":
    args.append("-Crelocation-model=pie")
os.execvp(args[0], args)
""", encoding="utf-8")
    wrapper.chmod(0o755)
    target = out / "deps"
    env = dict(os.environ, CARGO_NET_OFFLINE="true", RUSTC_WRAPPER=str(wrapper))
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "--workspace", "--target-dir", target, "-j2"], cwd=probe, env=env, check=True)
    return target / "release/deps"


def libraries(out, p, label):
    deps = dependencies(out, p, label != "stock")
    extra = q.stream.hex_library(deps, out / (label+"-hex"))
    args = q.base_args(p, deps, extra, out / (label+"-base"))
    source = out / (label+"-amount")
    source.mkdir()
    shutil.copyfile(HERE / "decimal.rs", source / "decimal.rs")
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-name=amount", "--crate-type=rlib",
                    "-Copt-level=3", "-Coverflow-checks=yes", "-Crelocation-model=pic",
                    "-Clinker-plugin-lto", "decimal.rs"], cwd=source, check=True)
    return [*args, "--extern", f"amount={source / 'libamount.rlib'}", f"-Ldependency={source}"]


def reference(out):
    path = out / "reply"
    path.mkdir()
    shutil.copyfile(HERE / "reply.rs", path / "reply.rs")
    for name in ("clearinghouse_json.rs", "position_json.rs"):
        shutil.copyfile(ROOT / "src/node115-position-integer" / name, path / name)
    subprocess.run(["rustc", "+1.95.0", "--edition=2015", "--crate-name=reply", "--crate-type=rlib",
                    "-Clinker-plugin-lto", "-Copt-level=3", "-Coverflow-checks=yes", "reply.rs"],
                   cwd=path, check=True)
    return ["--extern", f"reply={path / 'libreply.rlib'}"]


def compile_app(libs, p, dest, tests, *, prepared=True):
    dest.mkdir()
    shutil.copytree(p / "node/src", dest / "src")
    source = dest / "src/lib.rs"
    source.write_text(source.read_text(encoding="utf-8")+"\npub mod diag;\n", encoding="utf-8")
    shutil.copyfile(HERE / "row.rs", dest / "src/diag.rs")
    if tests:
        shutil.copyfile(HERE / "check.rs", dest / "main.rs")
    else:
        main = (p / "hl/src/main.rs").read_text(encoding="utf-8")
        (dest / "main.rs").write_text(tools.replace_once(
            main, "fn main() {", "fn main() {\n    node::diag::retain();"), encoding="utf-8")
    args = [*libs, "-Cdebuginfo=line-tables-only", "-Cllvm-args=-threads=1"]
    if prepared:
        args.extend(["--cfg", "prepared"])
    subprocess.run([*args, "--crate-name=node", "--crate-type=rlib", "-Ccodegen-units=5",
                    "-Clinker-plugin-lto", "src/lib.rs"], cwd=dest, check=True)
    live = dest / "live"
    q.link(dest, [*args, "--crate-name=hl", "-Clto=thin", "-Csave-temps",
                  "--extern=node=libnode.rlib", *(["--test", *tests] if tests else [])], live)
    return live


def exercise(live, cases):
    for name, data in cases.items():
        (live / (name+".bin")).write_bytes(data)
    q.run_tests(live)
    for program, source in (("ring", "snapshots"), ("tree", "snapshots"),
                            ("diffs", "diffs"), ("patterns", "patterns")):
        if (live / (program+".jsonl")).read_bytes() != cases[source]:
            raise ValueError(f"output drift for {program}")


def build(out, controls, repeat):
    import fixture

    cases = fixture.fixture()
    tests = reference(out)
    p = q.stream.prepare(out)
    print("Ordinary Serde", flush=True)
    plain = compile_app(libraries(out, p, "stock"), p, out / "ordinary", tests, prepared=False)
    exercise(plain, cases)

    # Run the control with exactly the same map hooks except for the tag.
    old = p / "vendor/serde-1.0.229/src/private/ser.rs"
    standard = old.read_text(encoding="utf-8")
    integer_calls(p)
    specialize(p)
    early = old.read_text(encoding="utf-8")
    if controls:
        print("Deferred tag read", flush=True)
        old.write_text(standard, encoding="utf-8")
        control = compile_app(libraries(out, p, "late"), p, out / "control", tests)
        exercise(control, cases)
        old.write_text(early, encoding="utf-8")
    print("Prepared JSON fields", flush=True)
    libs = libraries(out, p, "early")
    live = compile_app(libs, p, out / "tested", tests)
    exercise(live, cases)
    if repeat:
        other = compile_app(libs, p, out / "application", [])
    # Only after compilation and synthetic execution do we read the node.
    from origins import origins, r
    import verify_report as check

    for name, data in cases.items():
        print("identical output", name, data.count(b"\n"), len(data), r.sha(data))
    import paths
    from origins import WRITER, elf

    origins()
    (raw, entry), gaps, exact = check.inspect(live)
    code, fields, frame = gaps[WRITER]
    outer = paths.compare(code, fields, frame)
    if repeat:
        selected, other_gaps, hashes = check.inspect(other)
        twin, references, placed = other_gaps[WRITER]
        # Function, FDE, LSDA and CIE addresses are local to each executable.
        # Compare complete object and frame data after checking both links.
        if (selected != (raw, entry) or hashes != exact or code != twin or fields != references or
                elf.differences(frame, placed) or paths.compare(twin, references, placed) != outer):
            raise ValueError("different tested and retained comparisons")
        print("tested and retained programs agree")
    if controls:
        check.late_tag(control)
    doc = dict(sha256=r.SHA, records=[entry], unequal=outer,
               verified={hex(k): value for k, value in sorted(exact.items())})
    return {"field.bin": raw, "writer.bin": code, "records.json": (json.dumps(doc, indent=2)+"\n").encode()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--repeat", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write and not (args.repeat and args.controls):
        parser.error("--write requires --repeat and --controls")
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        result = build(Path(tmp), args.controls, args.repeat)
    from origins import r, require
    for name, data in result.items():
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, "regenerated evidence differs: " + name)
        print(r.sha(data), name)


if __name__ == "__main__":
    main()
