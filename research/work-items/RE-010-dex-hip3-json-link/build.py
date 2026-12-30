"""Build the locked batch-10 reader with local codegen probes. Never runs the binary."""
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys

BOX = runpy.run_path("research/work-items/RE-010-dex-hip3-boxed/census.py")
ROOT = Path.cwd()
VENDOR = ROOT/"src/node-runtime/vendor"


def once(text, old, new):
    if text.count(old) != 1:
        raise ValueError(old)
    return text.replace(old, new)


def build(dest, control):
    harness = dest/"harness"
    core = dest/"serde_core"
    reader = dest/"serde_json"
    search = dest/"memchr"
    shutil.copytree(BOX["HIGH"]["HARNESS"], harness)
    shutil.copytree(BOX["CORE"], core)
    shutil.copytree(VENDOR/"serde_json-1.0.154", reader)
    shutil.copytree(VENDOR/"memchr-2.8.3", search)
    (core/"src/de/value.rs").write_text(BOX["variant"](), encoding="utf-8")
    manifest = harness/"Cargo.toml"
    manifest.write_text(manifest.read_text(encoding="utf-8").replace("../../../../src/", str(ROOT)+"/src/"), encoding="utf-8")
    source = harness/"l/src/dex.rs"
    source.write_text(once(source.read_text(encoding="utf-8"), "    run_json(b);", """    run_json(b);
    use serde_json::de::{SliceRead, Read};
    let mut raw = Vec::new();
    drop(std::hint::black_box(SliceRead::new(b).parse_str_raw(&mut raw)));"""), encoding="utf-8")

    # Retain the bounds check in the caller by omitting a redundant optimizer assumption.
    path = search/"src/arch/generic/memchr.rs"
    path.write_text(once(path.read_text(encoding="utf-8"), """    if idx >= haystack.len() {
        core::hint::unreachable_unchecked();
    }
""", ""), encoding="utf-8")
    path = reader/"src/read.rs"
    s = path.read_text(encoding="utf-8")
    start = s.index("    fn position_of_index(")
    end = s.index("    fn skip_to_escape(", start)
    routine = once(s[start:end], "fn position_of_index(&self",
                   "#[inline(never)] fn position_of_index(slice: &[u8]").replace("self.slice", "slice")
    if not control:
        routine += """    #[inline(never)]
    fn raw_position(&self, at: usize) -> Position {
        Self::position_of_index(self.slice, at)
    }

"""
        s = once(s, "self.position_of_index(at)", "self.raw_position(at)")
    s = (s[:start]+routine+s[end:]).replace("self.position_of_index(", "Self::position_of_index(self.slice, ")
    s = once(s, "tri!(parse_escape(self, validate, scratch));\n                    start = self.index;",
             "tri!(parse_slice_escape(self, validate, scratch));\n                    start = self.index;")
    s = once(s, "fn parse_escape<'de,", """#[inline(never)]
fn parse_slice_escape(read: &mut SliceRead<'_>, validate: bool, scratch: &mut Vec<u8>) -> Result<()> {
    parse_escape(read, validate, scratch)
}

#[inline(always)] fn parse_escape<'de,""")
    if control:
        s = once(s, "#[inline(always)] fn parse_escape", "fn parse_escape")
    else:
        # Keep both sides of the mutual recursion concrete for SliceRead.
        s = once(s, "Self::position_of_index(self.slice, self.index)",
                 "let index = self.index; Self::position_of_index(self.slice, index)")
        a = s.index("#[inline(never)]\nfn parse_slice_escape")
        b = s.index("#[inline(always)] fn parse_escape")
        end = s.index("/// Adds a WTF-8 codepoint")
        pair = s[b:end].replace("#[inline(always)] fn parse_escape", "#[inline(never)] fn parse_escape")
        pair = pair.replace("<'de, R: Read<'de>>(", "<'de>(").replace("read: &mut R,", "read: &mut SliceRead<'de>,")
        pair = pair.replace("parse_escape", "parse_slice_escape").replace("parse_unicode_escape", "parse_slice_unicode_escape")
        s = s[:a]+pair+s[b:]
    path.write_text(s, encoding="utf-8")
    hb = ROOT/"src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2"
    prefix = "/home/ubuntu/hl/code_Mainnet/z_vendor/"
    flags = ["-C", "save-temps", "-C", "symbol-mangling-version=v0", "-C", "llvm-args=-import-instr-limit=70"]
    flags.extend(f"--remap-path-prefix={p}={prefix}{p.name}" for p in (core, hb, reader))
    env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=str(dest),
               CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags))
    cmd = ["cargo", "+1.95.0", "build", "-p", "alt_state_decode_bin", "--release", "--offline", "--locked", "-j5"]
    for p in (core, reader, search):
        cmd.extend(["--config", f'patch.crates-io.{p.name}.path="{p}"'])
    subprocess.run(cmd, cwd=harness, env=env, check=True)


if __name__ == "__main__":
    build(Path(sys.argv[1]).resolve(), sys.argv[2:] == ["control"])
