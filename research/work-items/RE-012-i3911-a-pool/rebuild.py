"""Compile the edition 2021 Pool and the two stream cleanup paths. Never run the driver."""
from pathlib import Path
import json
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
IP = ROOT / "src/net-utils/src/ip_semaphore"


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"source boundary changed: {old}")
    return text.replace(old, new)


def source(control):
    # The ordinary crate uses edition 2024. The comparison needs the external
    # observer call boundary and an edition 2021 spelling of the demotion test.
    text = replace_once(IP.with_suffix(".rs").read_text(encoding="utf-8"),
                        '#[path = "ip_semaphore/observer.rs"]\nmod observer;',
                        'extern crate observer;\n')
    text = replace_once(text, """if let L1Map::Large(m) = map
        && m.len() < minimum
    {""", """if let L1Map::Large(m) = map {
        if m.len() >= minimum { return; }""")
    if control:
        return text
    # Give the format temporary a local lifetime through the result move.
    # Preserve the production match, observer builder, and capture order.
    start = text.index("        Self {", text.index("impl PerIp {"))
    end = text.index("    }\n\n    fn lock_registry", start)
    old = text[start:end]
    expr = old[old.index("match &format!"):]
    expr = replace_once(expr, 'match &format!("profiled_mutex/{name}/acquire_all")',
                        'match &label')
    expr = replace_once(expr, '            },\n        }\n', '            };\n')
    return text[:start] + """        let state = Mutex::new(registry);
        let lock = LockId::new(name.clone());
        let label = format!("profiled_mutex/{name}/acquire_all");
        let profile = """ + expr + "        Self { state, lock, profile }\n" + text[end:]


def build(work):
    work.mkdir(parents=True, exist_ok=True)
    deps = work / "deps"
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
           "--manifest-path", str(HERE / "Cargo.toml"), "--target-dir", str(deps),
           "--message-format=json"]
    messages = subprocess.check_output(cmd, text=True)
    libs = {r["target"]["name"]: f for r in map(json.loads, messages.splitlines())
            if r["reason"] == "compiler-artifact" for f in r["filenames"] if f.endswith(".rlib")}
    args = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
            "--crate-name=ip_admission", "-Ccodegen-units=4", "--cfg", 'feature="tokio-permits"',
            "-Crelocation-model=pie", "-Clto=thin", "-Csave-temps",
            "-L", "dependency=" + str(deps / "release/deps")]
    for lib in ("node115_base", "chrono", "tokio", "parking_lot", "rayon_core",
                "rand", "tikv_jemallocator", "observer"):
        args += ["--extern", lib + "=" + libs[lib]]
    for variant in ("named", "temporary"):
        out = work / variant
        (out / "ip_semaphore").mkdir(parents=True)
        (out / "ip_semaphore.rs").write_text(source(variant == "temporary"), encoding="utf-8")
        shutil.copyfile(IP / "profile.rs", out / "ip_semaphore/profile.rs")
        shutil.copyfile(HERE / "main.rs", out / "main.rs")
        subprocess.run(args + ["--remap-path-prefix=" + str(out) + "=net_utils/src",
                               "--out-dir", str(out), str(out / "main.rs")], check=True)


if __name__ == "__main__":
    build(Path(sys.argv[1]).resolve())
