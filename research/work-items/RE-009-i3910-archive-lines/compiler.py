"""Build the archive-line probe, preserving all pinned dependencies.

The numeric and field projections follow the project's MIT record
probes. Only the disposable build copies are extended.
"""
import importlib.util
import os
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-008-i3926-query-writers"
spec = importlib.util.spec_from_file_location("query_compiler", BASE / "build.py")
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
tools = q.tools


def prepare(p):
    vendor = p / "vendor"
    core = vendor / "serde_core-1.0.229/src/ser/mod.rs"
    text = core.read_text(encoding="utf-8")
    end = text.index("\n}", text.index("pub trait Serialize {"))
    extra = """
    /// Serialize a value after the key in this compact JSON probe.
    #[inline(always)]
    fn append_value<M: SerializeMap + ?Sized>(&self, map: &mut M) -> Result<(), M::Error> {
        map.serialize_value(self)
    }"""
    text = text[:end] + extra + text[end:]
    slot = text.index("\n}", text.index("pub trait Serializer: Sized"))
    method = """
    /// Visit an archive record's fields, then finish it in the caller's slot.
    #[inline(always)]
    fn write_archive<C>(self, emit: C) -> Result<Self::Ok, Self::Error>
    where C: FnOnce(&mut Self::SerializeStruct) -> Result<(), Self::Error> {
        let mut row = self.serialize_struct("BlockAndReceipts", 5)?;
        emit(&mut row)?;
        SerializeStruct::end(row)
    }
"""
    core.write_text(text[:slot]+method+text[slot:], encoding="utf-8")
    js = vendor / "serde_json-1.0.154/src/ser.rs"
    lines = js.read_text(encoding="utf-8").splitlines(keepends=True)
    markers = {135: "serialize_u32", 142: "serialize_u64",
               321: "serialize_tuple_variant", 491: "serialize_element", 560: "serialize_field",
               582: "serialize_field", 620: "serialize_key", 646: "serialize_value",
               692: "serialize_field", 738: "serialize_field", 1644: "write_u32", 1655: "write_u64"}
    for n, spelling in markers.items():
        if "fn "+spelling not in lines[n-1]:
            raise ValueError("serde_json signature drift")
        lines[n-2] = tools.replace_once(lines[n-2], "#[inline]", "#[inline(always)]")
    lines[409] = tools.replace_once(lines[409], "fn collect_str<T>", "#[inline(never)] fn collect_str<T>")
    if any(lines[n].strip() for n in (61, 304, 666)):
        raise ValueError("no room to keep the original line numbers")
    lines[61] = 'include!("projection.rs");\n'
    lines[304] = '    archive_methods!();\n'
    lines[666] = '    field_entry!();\n'
    js.write_text("".join(lines), encoding="utf-8")
    js.with_name("projection.rs").write_text("""
// Used only by the Vec-backed serializer in this probe. On this path an
// io::Error from the final one-byte push is impossible. Keep the normal
// Serde result for every field and for the standard comparison build.
#[inline(never)]
fn archive_finish<W: io::Write, F: Formatter>(row: &mut Compound<W, F>) {
    if let Compound::Map { ser, state } = row {
        if !matches!(state, State::Empty) {
            ser.formatter.end_object(&mut ser.writer).expect("in-memory archive sink");
        }
    }
}
macro_rules! archive_methods {
    () => {
        #[inline(always)]
        fn write_archive<C>(self, emit: C) -> Result<()>
        where C: FnOnce(&mut Self::SerializeStruct) -> Result<()> {
            let mut row = self.serialize_struct("BlockAndReceipts", 5)?;
            emit(&mut row)?;
            archive_finish(&mut row);
            Ok(())
        }
    };
}
macro_rules! field_entry {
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
    return q.base_args(p, deps, extra, out / (label+"-base"))
