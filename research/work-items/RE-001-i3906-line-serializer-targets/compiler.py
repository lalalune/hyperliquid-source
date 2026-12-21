"""Build the compact-line probe, preserving all pinned dependencies.

The numeric, tag and field projections follow the project's MIT record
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
    text = core.read_text()
    end = text.index("\n}", text.index("pub trait Serialize {"))
    extra = """
    /// Serialize a value after the key in this compact JSON probe.
    #[inline(always)]
    fn append_value<M: SerializeMap + ?Sized>(&self, map: &mut M) -> Result<(), M::Error> {
        map.serialize_value(self)
    }"""
    text = text[:end] + extra + text[end:]
    end = text.index("\n}", text.index("pub trait Serializer: Sized {"))
    record = """
    /// Format the response payload through the ordinary variant interface.
    fn response_variant<T: ?Sized + Serialize>(self, name: &'static str, index: u32,
            variant: &'static str, value: &T) -> Result<Self::Ok, Self::Error> {
        self.serialize_newtype_variant(name, index, variant, value)
    }
"""
    core.write_text(text[:end]+record+text[end:])
    # Carry just the selected tag name from the adjacent tag descriptor.
    private = vendor / "serde-1.0.229/src/private/ser.rs"
    mark = "impl Serialize for AdjacentlyTaggedEnumVariant {"
    private.write_text(tools.replace_once(private.read_text(), mark, mark+"""
    #[inline(always)]
    fn append_value<M: SerializeMap + ?Sized>(&self, map: &mut M) -> Result<(), M::Error> {
        map.serialize_value(self.variant_name)
    }
"""))
    js = vendor / "serde_json-1.0.154/src/ser.rs"
    lines = js.read_text().splitlines(keepends=True)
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
    lines[304] = '    response_method!();\n'
    lines[666] = '    field_entry!();\n'
    text = "".join(lines)
    begin = text.index("    fn serialize_newtype_variant<T>(")
    end = text.index("    fn serialize_none(", begin)
    method = text[begin:end]
    # Preserve the loads between the opening brace, label, colon and
    # payload. These are compiler constraints only. Keep line numbers.
    fence = "core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::AcqRel);"
    label = "tri!(self.serialize_str(variant));"
    value = "tri!(value.serialize(&mut *self));"
    method = tools.replace_once(method, label, fence+" "+label+" "+fence)
    method = tools.replace_once(method, value, value+" "+fence)
    # Keep the regular enum path intact for all other record types.
    method = method[:method.rindex("}")+1]
    method = tools.replace_once(method, "fn serialize_newtype_variant", "fn response_variant")
    js.write_text(text)
    js.with_name("projection.rs").write_text("""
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
"""+'macro_rules! response_method{()=>{\n#[inline]\n'+method+'\n};}\n')


def integer_calls(p):
    # Keep the original arithmetic, tables and invocation line numbers.
    # The two numeric widths used by the node have their own calls.
    path = p / "itoa-1.0.11/src/lib.rs"
    text = path.read_text()
    begin = text.index("macro_rules! impl_Integer {")
    end = text.index("macro_rules! impl_Integer128")
    block = tools.replace_once(text[begin:end], "=> $t:ident", "=> $t:ident [$hint:meta]")
    block = tools.replace_once(block, "            #[inline]", "            #[$hint]")

    def hint(match):
        return match[0]+(" [inline(never)]" if match[0] in ("u32", "u64") else " [inline]")

    block = re.sub(r"(?<= => )([iu](?:8|16|32|64|size))\b", hint, block)
    if block.count("[inline(never)]") != 2:
        raise ValueError("two integer widths")
    path.write_text(text[:begin]+block+text[end:])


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
""")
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
