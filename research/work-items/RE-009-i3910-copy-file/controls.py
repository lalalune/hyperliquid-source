#!/usr/bin/env python3
"""RE-009-i3910-copy-file controls: one source edit at a time on the build.sh workspace, then
compare the rebuilt copy_file (0x1505de0, 431 B) and ensure_dirs (0x15020f0, 210 B) with node #115.
Usage: controls.py SCRATCH [name ...]. Environment: CGU, EDITION, DBG change the profile.
Prints per control: copy_file (rebuilt size, bytes differing outside relocations, unmasked equal) and
ensure_dirs (size, unmasked equal). The packet sources are never modified. MIT."""
import os, subprocess, sys, glob
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
FU = os.path.join(ROOT, "research/work-items/RE-009-node115-file-utils")
sys.path.insert(0, FU)
import match as m
m.FUNCS=[("copy_file","9copy_file17h",0x1505DE0,0x1505F8F),("ensure_dirs","11ensure_dirs17h",0x15020f0,0x15021c2)]
SCRATCH = os.path.abspath(sys.argv[1])
subprocess.run(["bash", os.path.join(HERE, "build.sh"), SCRATCH], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
W = os.path.join(SCRATCH, "ws")
base = open(os.path.join(FU, "base/src/fu.rs")).read()
D = "crate::sleep_retry::Duration"
SR = "crate::sleep_retry::sleep_retry"
HEAD = "pub fn copy_file(src: &str, dst: &str) -> Result<()> {\n"
CHECK = '    if !is_file(src) {\n        return Err(crate::err!("copy_file: source file {src} doesn\'t exist"));\n    }\n'
RETRY = f'    {SR}(|| Ok(std::fs::copy(src, dst)?), "copy_file", Some(&[{D}(1.0), {D}(5.0), {D}(30.0)]))?;\n    Ok(())\n}}\n'
ENSURE_FN = '''
#[inline(always)]
fn ensure(path: &str) -> Result<()> {
    let dir = Path::new(path).parent().and_then(Path::to_str).unwrap_or(path);
    if !is_dir(dir) {
        std::fs::create_dir_all(dir).map_err(|e| anyhow!("ensure_dirs {dir}: {e}"))?;
    }
    Ok(())
}
'''
V = {
 "base": HEAD + CHECK + "    ensure_dirs(dst)?;\n" + RETRY,
 "ensure-always": ENSURE_FN + HEAD + CHECK + "    ensure(dst)?;\n" + RETRY,
 "inline-body": HEAD + CHECK + '''    let dir = parent_dir(dst).unwrap_or(dst);
    if !is_dir(dir) {
        std::fs::create_dir_all(dir).map_err(|e| anyhow!("ensure_dirs {dir}: {e}"))?;
    }
''' + RETRY,
 "map-unit": HEAD + CHECK + "    ensure_dirs(dst)?;\n" + f'    {SR}(|| Ok(std::fs::copy(src, dst)?), "copy_file", Some(&[{D}(1.0), {D}(5.0), {D}(30.0)])).map(|_| ())\n}}\n',
 "else-branch": HEAD + '    if is_file(src) {\n        ensure_dirs(dst)?;\n' + RETRY.replace("    Ok(())\n}\n", "        Ok(())\n    } else {\n        Err(crate::err!(\"copy_file: source file {src} doesn't exist\"))\n    }\n}\n"),
 "bail-fn": '''#[inline(always)]
fn missing(src: &str) -> anyhow::Error { crate::err!("copy_file: source file {src} doesn't exist") }
''' + HEAD + '    if !is_file(src) {\n        return Err(missing(src));\n    }\n    ensure_dirs(dst)?;\n' + RETRY,
}
V["noinline"] = "#[inline(never)]\n" + V["base"]
V["let-closure"] = HEAD + CHECK + "    ensure_dirs(dst)?;\n    let copy = || Ok(std::fs::copy(src, dst)?);\n" + RETRY.replace("(|| Ok(std::fs::copy(src, dst)?),", "(copy,")
V["positional"] = V["base"].replace("{src} doesn't exist\")", "{} doesn't exist\", src)")
V["err-two-step"] = HEAD + '    if !is_file(src) {\n        let e = crate::err!("copy_file: source file {src} doesn\'t exist");\n        return Err(e);\n    }\n' + "    ensure_dirs(dst)?;\n" + RETRY
V["static-sleeps"] = "static COPY_SLEEPS: [crate::sleep_retry::Duration; 3] = [crate::sleep_retry::Duration(1.0), crate::sleep_retry::Duration(5.0), crate::sleep_retry::Duration(30.0)];\n" + HEAD + CHECK + "    ensure_dirs(dst)?;\n" + RETRY.replace(f"Some(&[{D}(1.0), {D}(5.0), {D}(30.0)])", "Some(&COPY_SLEEPS)")
V["ensure-ref"] = HEAD + CHECK + "    ensure_dirs(&dst)?;\n" + RETRY.replace("copy(src, dst)", "copy(&src, &dst)")
V["path-closure"] = HEAD + CHECK + "    ensure_dirs(dst)?;\n" + RETRY.replace("std::fs::copy(src, dst)", "std::fs::copy(Path::new(src), Path::new(dst))")
VB = {"inline-ensure": ("pub fn ensure_dirs", "#[inline]\npub fn ensure_dirs"),
      "always-ensure": ("pub fn ensure_dirs", "#[inline(always)]\npub fn ensure_dirs"),
      "inline-parent": ("fn parent_dir", "#[inline]\nfn parent_dir"),
      "never-parent": ("fn parent_dir", "#[inline(never)]\nfn parent_dir"),
      "inline-isfile": ("#[inline(never)]\npub fn is_file", "pub fn is_file")}
for k in VB: V[k] = V["base"]
MODS = {"own-module": "use crate::fu::{ensure_dirs, is_file};\nuse anyhow::Result;\n\n" + V["base"],
        "own-module-noinline": "use crate::fu::{ensure_dirs, is_file};\nuse anyhow::Result;\n\n#[inline(never)]\n" + V["base"]}
for k in MODS: V[k] = ""
V["err-q"] = HEAD + '    if !is_file(src) {\n        Err(crate::err!("copy_file: source file {src} doesn\'t exist"))?\n    }\n    ensure_dirs(dst)?;\n' + RETRY
V["result-let"] = HEAD + CHECK + "    ensure_dirs(dst)?;\n" + RETRY.replace(f"    {SR}(", f"    let r = {SR}(").replace("]))?;", "]));\n    r?;")
V["ensure-match"] = HEAD + CHECK + "    if let Err(e) = ensure_dirs(dst) {\n        return Err(e);\n    }\n" + RETRY
V["dst-first-closure"] = HEAD + CHECK + "    ensure_dirs(dst)?;\n" + RETRY.replace("|| Ok(std::fs::copy(src, dst)?)", "|| -> Result<u64> { Ok(std::fs::copy(src, dst)?) }")
V["copy-path-src"] = HEAD + CHECK + "    ensure_dirs(dst)?;\n" + RETRY.replace("|| Ok(std::fs::copy(src, dst)?)", "|| std::fs::copy(src, dst).map_err(anyhow::Error::from)")
ED = "    let dir = parent_dir(path).unwrap_or(path);\n"
VB["e-andthen-closure"] = (ED, "    let dir = Path::new(path).parent().and_then(|p| p.to_str()).unwrap_or(path);\n")
VB["e-andthen"] = (ED, "    let dir = Path::new(path).parent().and_then(Path::to_str).unwrap_or(path);\n")
VB["e-match"] = (ED, "    let dir = match parent_dir(path) {\n        Some(d) => d,\n        None => path,\n    };\n")
VB["e-ifelse"] = (ED, "    let dir = if let Some(d) = parent_dir(path) { d } else { path };\n")
OLD_E = """pub fn ensure_dirs(path: &str) -> Result<()> {
    let dir = parent_dir(path).unwrap_or(path);
    if !is_dir(dir) {
        std::fs::create_dir_all(dir).map_err(|e| anyhow!("ensure_dirs {dir}: {e}"))?;
    }
    Ok(())
}"""
MK = """fn mkdirs(dir: &str) -> Result<()> {
    if !is_dir(dir) {
        std::fs::create_dir_all(dir).map_err(|e| anyhow!("ensure_dirs {dir}: {e}"))?;
    }
    Ok(())
}
"""
VB["e-helper"] = (OLD_E, MK + "pub fn ensure_dirs(path: &str) -> Result<()> {\n    mkdirs(parent_dir(path).unwrap_or(path))\n}")
VB["e-helper-inline"] = (OLD_E, "#[inline]\n" + MK + "pub fn ensure_dirs(path: &str) -> Result<()> {\n    mkdirs(parent_dir(path).unwrap_or(path))\n}")
VB["e-shadow"] = (OLD_E, OLD_E.replace("unwrap_or(path);\n", "unwrap_or(path);\n    let dir = dir;\n"))
VB["e-deferred"] = (OLD_E, OLD_E.replace("    let dir = parent_dir(path).unwrap_or(path);\n", "    let dir;\n    dir = parent_dir(path).unwrap_or(path);\n"))
VB["e-ifnot-ret"] = (OLD_E, OLD_E.replace("""    if !is_dir(dir) {
        std::fs::create_dir_all(dir).map_err(|e| anyhow!("ensure_dirs {dir}: {e}"))?;
    }
    Ok(())""", """    if is_dir(dir) {
        return Ok(());
    }
    std::fs::create_dir_all(dir).map_err(|e| anyhow!("ensure_dirs {dir}: {e}"))"""))
for k in list(VB): V.setdefault(k, V["base"])
names = sys.argv[2:] or list(V)
data = open(m.TARGET, "rb").read()
text = next(s for s in m.sections(data) if s["name"] == ".text")
tgt = data[text["offset"] + 0x1505de0 - text["address"]:text["offset"] + 0x1505f8f - text["address"]]
tgt2 = data[text["offset"] + 0x15020f0 - text["address"]:text["offset"] + 0x15021c2 - text["address"]]
cgu = os.environ.get("CGU")
toml = open(W + "/Cargo.toml").read()
import re
if cgu: open(W + "/Cargo.toml", "w").write(re.sub(r"codegen-units = \d+", "codegen-units = " + cgu, toml))
dbg = os.environ.get("DBG")
t2 = open(W + "/Cargo.toml").read()
import re as _re
t2 = _re.sub(r"\ndebug = .*", "", t2)
if dbg: t2 = t2.replace("overflow-checks = true", "overflow-checks = true\ndebug = " + dbg)
open(W + "/Cargo.toml", "w").write(t2)
ed = os.environ.get("EDITION", "2021")
bt = open(os.path.join(FU, "base/Cargo.toml")).read().replace("edition = \"2021\"", "edition = \"%s\"" % ed)
open(W + "/base/Cargo.toml", "w").write(bt)
for n in names:
    b0 = base.replace(*VB[n]) if n in VB else base
    open(W + "/base/src/fu.rs", "w").write(b0 + "\n" + V[n])
    lib = open(os.path.join(FU, "base/src/lib.rs")).read() + "pub mod sleep_retry;\n"
    if n in MODS:
        open(W + "/base/src/copy.rs", "w").write(MODS[n])
        lib += "pub mod copy;\n"
    open(W + "/base/src/lib.rs", "w").write(lib)
    mn = open(W + "/app/src/main.rs").read()
    mn = mn.replace("b(copy_file(", "b(base::copy::copy_file(") if n in MODS else mn.replace("b(base::copy::copy_file(", "b(copy_file(")
    open(W + "/app/src/main.rs", "w").write(mn)
    for o in glob.glob(os.path.join(SCRATCH, "release/deps/*.o")):
        os.remove(o)
    r = subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--release", "-q"],
                       cwd=W, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                       env={**os.environ, "RUSTFLAGS": "-C save-temps", "CARGO_TARGET_DIR": SCRATCH})
    r.stdout = "\n".join([line for line in r.stdout.splitlines() if line.startswith("error")][:10])
    if r.stdout: r.stdout += "\n"
    res = []
    for sec, b, rels in m.objects(os.path.join(SCRATCH, "release/deps")):
        if "copy_file17h" in sec or "copy9copy_file17h" in sec:
            masked = {i for x in rels for i in range(x["offset"], x["offset"] + 4)}
            diff = [i for i in range(min(len(b), len(tgt))) if b[i] != tgt[i] and i not in masked]
            res.append((len(b), len(diff), m.unmasked_equal(b, tgt, rels)))
        if "11ensure_dirs17h" in sec:
            res.append(("ensure_dirs", len(b), m.unmasked_equal(b, tgt2, rels)))
    print(n, res, r.stdout.strip()[:300], flush=True)
