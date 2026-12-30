"""#3920. Build the Hip3 JSON reader probe in a fresh directory. No target execution."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
HARNESS = ROOT / "research/work-items/RE-007-node115-dex-registry-identity-batch-10/harness"
VENDOR = ROOT / "src/node-runtime/vendor"
PATH_PREFIX = "/home/ubuntu/hl/code_Mainnet/z_vendor/"
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def once(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f"changed source around {old!r}")
    return source.replace(old, new)


def adapt_reader(reader):
    # The slice/index and concrete escape-pair hypotheses from
    # RE-010-dex-hip3-json-link, here applied to 1.0.152. It has no separate
    # position_of_index call on the raw-buffer error path.
    path = reader / "src/read.rs"
    s = path.read_text(encoding="utf-8")
    start = s.index("    fn position_of_index(")
    stop = s.index("    fn skip_to_escape(", start)
    body = once(s[start:stop], "fn position_of_index(&self",
                "#[inline(never)] fn position_of_index(slice: &[u8]").replace("self.slice", "slice")
    s = (s[:start] + body + s[stop:]).replace("self.position_of_index(", "Self::position_of_index(self.slice, ")
    s = once(s, "Self::position_of_index(self.slice, self.index)",
             "let index = self.index; Self::position_of_index(self.slice, index)")
    s = once(s, "tri!(parse_escape(self, validate, scratch));\n                    start = self.index;",
             "tri!(parse_slice_escape(self, validate, scratch));\n                    start = self.index;")
    start = s.index("fn parse_escape<'de,")
    end = s.index("/// Adds a WTF-8 codepoint", start)
    pair = s[start:end].replace("<'de, R: Read<'de>>(", "<'de>(")
    pair = pair.replace("read: &mut R,", "read: &mut SliceRead<'de>,")
    pair = pair.replace("parse_escape", "parse_slice_escape").replace("parse_unicode_escape", "parse_slice_unicode_escape")
    path.write_text(s[:start] + "#[inline(never)] " + pair + s[start:], encoding="utf-8")


def build(dest, control):
    # The generator only writes under dest. The locked batch-10 harness and
    # vendored license files are left untouched in the source tree.
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as capture:
        if hashlib.file_digest(capture, "sha256").hexdigest() != NODE:
            raise ValueError("wrong node #115 digest")
    dest.mkdir(parents=True)
    harness, core, reader, search = (dest / k for k in ("harness", "serde_core", "serde_json", "memchr"))
    shutil.copytree(HARNESS, harness)
    shutil.copytree(VENDOR / "serde_core-1.0.229", core)
    shutil.copytree(ROOT / "src/global-constants/vendor/serde_json-1.0.152", reader)
    shutil.copytree(VENDOR / "memchr-2.8.3", search)
    # Core and JSON source probes use standard Cargo path overrides.
    for name in ("Cargo.toml", "l/Cargo.toml", "Cargo.lock"):
        path = harness / name
        text = once(path.read_text(encoding="utf-8"), "1.0.154", "1.0.152")
        path.write_text(text.replace("../../../../src/", str(ROOT) + "/src/"), encoding="utf-8")
    path = harness / "b/Cargo.toml"
    path.write_text(once(path.read_text(encoding="utf-8"), 'tikv-jemallocator = "=0.6.0"',
                         'tikv-jemallocator = { version = "=0.6.0", features = ["stats", "profiling"] }'), encoding="utf-8")
    path = harness / "l/src/dex.rs"
    path.write_text(once(path.read_text(encoding="utf-8"), "    run_json(b);", """    run_json(b);
    std::hint::black_box(core::ptr::drop_in_place::<serde_json::Error> as unsafe fn(*mut serde_json::Error));
    use serde_json::de::{SliceRead, Read};
    let mut raw = Vec::new();
    drop(std::hint::black_box(SliceRead::new(b).parse_str_raw(&mut raw)));"""), encoding="utf-8")
    path = core / "src/de/impls.rs"
    path.write_text(once(path.read_text(encoding="utf-8"), "(T), Box<T>, Box::new", "(T), Box<T>, decode_box")
                    + "\n" + (HERE / "box.rs").read_text(encoding="utf-8"), encoding="utf-8")
    path = search / "src/arch/generic/memchr.rs"
    path.write_text(once(path.read_text(encoding="utf-8"), """    if idx >= haystack.len() {
        core::hint::unreachable_unchecked();
    }
""", ""), encoding="utf-8")
    adapt_reader(reader)
    wrapper = dest / "compile.sh"
    shutil.copyfile(HERE / "compile.sh", wrapper)
    wrapper.chmod(0o700)
    flags = ["-C", "save-temps", "-C", "symbol-mangling-version=v0", "-C", "llvm-args=-import-instr-limit=70"]
    for path, name in ((core, "serde_core"), (reader, "serde_json"), (VENDOR / "rmp-serde-1.3.0", "rmp-serde"),
                       (ROOT / "src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2", "hashbrown-0.15.2")):
        flags.append(f"--remap-path-prefix={path}={PATH_PREFIX}{name}")
    env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=str(dest), CARGO_HOME=str(dest / "empty"),
               CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags), RUSTC_WRAPPER=str(wrapper),
               ALLOC_WEIGHT="2000" if control else "1250")
    args = ["cargo", "+1.95.0", "build", "-p", "alt_state_decode_bin", "--release", "--locked", "--offline",
            "-j2", "--config", "profile.release.package.alt_state_decode.codegen-units=24"]
    for path in (core, reader, search):
        args += ["--config", f'patch.crates-io.{path.name}.path="{path}"']
    subprocess.run(args, cwd=harness, env=env, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--control", action="store_true")
    opts = parser.parse_args()
    build(opts.directory.resolve(), opts.control)
