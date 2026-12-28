"""Join the checkpoint retry functions to the AwsName cleanup gate in a private Cargo workspace."""
from pathlib import Path
import shutil
import sys

dst = Path(sys.argv[1]).absolute()
profile = sys.argv[2]
if profile not in ("primary", "direct", "inline-drop", "same-location"):
    raise ValueError("unknown profile")
src = Path("research/work-items")
gate = src / "RE-015-node115-name-gated-cleanup-gate/harness"
retry = src / "RE-009-node115-checkpoint-retries"
shutil.copytree(gate, dst)
for name, crate in [("cadence", "util"), ("limited_display", "store")]:
    shutil.copyfile(f"src/node115-base/src/{name}.rs", dst / f"{crate}/src/{name}.rs")
(dst / "util/src/lib.rs").write_text((retry / "time.rs").read_text(encoding="utf-8").replace(
    '#[path = "../../../src/node115-base/src/cadence.rs"]\n', ''), encoding="utf-8")
with open(dst / "util/Cargo.toml", "a") as st:
    st.write(next(x for x in (retry / "Cargo.toml").read_text(encoding="utf-8").splitlines(True) if x.startswith("chrono = ")))
(dst / "store/Cargo.toml").write_text((gate / "store/Cargo.toml").read_text(encoding="utf-8").split("anyhow = ")[0]
                                       + 'anyhow = "=1.0.86"\n', encoding="utf-8")
# Preserve both pinned graphs. Use the registry anyhow and exact build dependencies of the retry program.
pre, *crates = (retry / "Cargo.lock").read_text(encoding="utf-8").split("[[package]]")
keep = [c for c in crates if not c.startswith('\nname = "checkpoint-retries"')]
for c in (gate / "Cargo.lock").read_text(encoding="utf-8").split("[[package]]")[1:]:
    name = c.split('"')[1]
    if name in ("gc", "store", "app", "util"):
        keep.append(c.rstrip() + ('\ndependencies = [\n "chrono",\n]' if name == "util" else '') + "\n\n")
(dst / "Cargo.lock").write_text(pre + "".join("[[package]]"+c.rstrip()+"\n\n" for c in sorted(keep)).rstrip()+"\n", encoding="utf-8")

old = (gate / "store/src/lib.rs").read_text(encoding="utf-8")
body = (retry / "main.rs").read_text(encoding="utf-8")
out = """#![forbid(unsafe_code)]
use std::{fs, hint::black_box, thread};
use anyhow::Result;
use util::{duration_from_seconds, is_file, is_dir};
mod limited_display;
use limited_display::LimitedDisplay;

"""
out += old[old.index("use gc"):old.index("#[inline(never)]")]
out += body[body.index("#[derive"):body.index("use anyhow")]
out += body[body.index("#[inline(never)]"):body.index("#[inline(never)]\nfn remove_dir")].replace(
    "fn copy_file(", "pub fn copy_file(")
out += body[body.index("// Preserve"):body.index("#[cfg(")]
out += """#[inline(always)]
fn remove(path: &str, name: &str, times: Option<&[Duration]>, direct: bool) -> Result<()> {
    let op = || Ok(fs::remove_dir_all(path)?);
    if direct {
        sleep_retry(op, name, times)
    } else {
        expose(op, name, times)
    }
}

#[inline(never)]
pub fn remove_other(p: &String, n: u64) -> bool {
    remove(p.as_str(), "remove_other", Some(&[Duration(n as f64)]), false).is_ok()
}

"""
out += old[old.index("#[inline(never)]\npub fn cleanup"):].replace(
    'retry(&dir.as_str(), "remove_dir", 0)', 'remove(dir.as_str(), "remove_dir", None, true)')
app = (gate / "app/src/main.rs").read_text(encoding="utf-8")
app = app.replace("    store::cleanup", """    std::hint::black_box(store::copy_file as fn(&str, &str) -> _);
    store::cleanup""")

# Put the getter in the configuration crate. ThinLTO may import the code but keeps its source constants.
with open(dst / "gc/src/lib.rs", "a") as st:
    st.write("\npub fn aws_name() -> AwsName { STATIC_CONFIG.aws_name }\n")
out = out.replace("use gc::{AwsName, STATIC_CONFIG};", "use gc::AwsName;").replace(
    "STATIC_CONFIG.aws_name,", "gc::aws_name(),")
# Use the linked metadata predicate and a second lazy argument cell from the established base model.
base = src / "RE-009-i3910-storage-reference-fixes/harness/base/src"
fu = (base / "fu.rs").read_text(encoding="utf-8")
fu = "use std::path::Path;\n" + fu[fu.index("#[inline(never)]"):fu.index("fn parent_dir")]
mode = (base / "build_mode.rs").read_text(encoding="utf-8").replace("pub static BUILD_MODE:", "pub(crate) static BUILD_MODE:")
(dst / "store/src/build_mode.rs").write_text(mode, encoding="utf-8")
out = out.replace("use util::{duration_from_seconds, is_file, is_dir};", """use util::duration_from_seconds;
pub mod fu;
mod build_mode;
use fu::{is_file, is_dir};""")
out = out.replace('static OTHER: LazyLock<String> = LazyLock::new(|| String::from("other"));',
                  "use build_mode::BUILD_MODE as OTHER;").replace("util::is_dir(&dir)", "is_dir(&dir)")
app = app.replace("    store::cleanup", """    std::hint::black_box(store::fu::is_dir as fn(&str) -> bool);
    store::cleanup""")

# Keep both borrowed and owned message forms alive at the crate boundary.
out += """
#[inline(never)]
pub fn retain_errors() {
    black_box(anyhow::Error::msg::<String> as fn(String) -> _);
    black_box(anyhow::Error::msg::<&'static str> as fn(&'static str) -> _);
    black_box(drop::<std::io::Error> as fn(std::io::Error));
}
"""
app = app.replace("    store::cleanup", "    store::retain_errors();\n    store::cleanup")
with open(dst / "Cargo.toml", "a") as st:
    st.write("\n[profile.release.package.store]\ncodegen-units = 6\n")

# Retain the same std filesystem dependencies exercised by the standalone vendor census.
app = app.replace("    store::retain_errors();", """    use std::{fs, hint::black_box as b};
    let p: &str = b(&s);
    let _ = b(fs::OpenOptions::new().read(true).open(p));
    let _ = b(fs::File::create(p));
    let _ = b(fs::read_dir(p));
    let _ = b(fs::metadata(p));
    let _ = b(fs::canonicalize(p));
    let _ = b(fs::create_dir_all(p));
    let _ = b(fs::remove_file(p));
    let _ = b(fs::copy(p, p));
    let _ = b(fs::rename(p, p));
    let _ = b(fs::read_link(p));
    let _ = b(fs::symlink_metadata(p));
    let _ = b(fs::hard_link(p, p));
    b(store::fu::is_file(p));
    b(store::fu::is_dir(p));
    store::retain_errors();""")

if profile == "direct":
    out = out.replace("Duration(n as f64)]), false", "Duration(n as f64)]), true")
if profile == "same-location":
    out = out.replace("gc::aws_name(),", "gc::STATIC_CONFIG.aws_name,")
if profile != "inline-drop":
    fu += """
#[inline(never)]
pub fn keep_glue() {
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
}
"""
    app = app.replace("    store::retain_errors();", "    store::fu::keep_glue();\n    store::retain_errors();")
(dst / "store/src/lib.rs").write_text(out, encoding="utf-8")
(dst / "store/src/fu.rs").write_text(fu, encoding="utf-8")
(dst / "app/src/main.rs").write_text(app, encoding="utf-8")
