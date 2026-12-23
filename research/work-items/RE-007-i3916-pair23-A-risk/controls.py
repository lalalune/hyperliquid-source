"""Check real Rust tests against independently compiled edits in a temporary directory."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

crate = Path(sys.argv[1]).resolve()
target = Path(sys.argv[2]).resolve()
deps = target / "debug/deps"
rust = ["rustc", "+1.95.0", "--edition=2021", "-L", f"dependency={deps}"]
for lib in ["node115_funding_premium", "rayon"]:
    # Pass a dedicated host build directory containing just one dependency set.
    path, = deps.glob(f"lib{lib}-*.rlib")
    rust.extend(["--extern", f"{lib}={path}"])
source = (crate / "lib.rs").read_text()
changes = {
    "baseline": ("", ""),
    "local_skip": ("skip.contains(&asset)", "skip.contains(&(asset % 10_000))"),
    "wrong_row": ("(asset % 10_000)", "(asset % 1_000)"),
    "wrong_reference": ("oracle[i].reference", "oracle[i].rest[0]"),
    "lost_bits": ("Mark::Oracle(reference)", "Mark::Oracle(reference as f64 as u64)"),
    "lost_premium": ("Mark::Premium(quote.value)", "Mark::Premium(-quote.value)"),
}
with tempfile.TemporaryDirectory(dir=target) as folder:
    tmp = Path(folder)
    for label, (old, new) in changes.items():
        if old and source.count(old) != 1:
            raise ValueError(old)
        path = tmp / "lib.rs"
        path.write_text(source.replace(old, new))
        subprocess.run(rust + ["--crate-name=node115_owned_marks", "--crate-type=rlib",
                               str(path), "--out-dir", folder], check=True)
        subprocess.run(rust + ["--test", str(crate / "tests/owned.rs"), "--extern",
                               f"node115_owned_marks={tmp}/libnode115_owned_marks.rlib",
                               "-o", str(tmp / "check")], check=True)
        run = subprocess.run([str(tmp / "check"), "--test-threads=1"], text=True,
                             env=dict(os.environ, RAYON_NUM_THREADS="2"), capture_output=True)
        failed = [line.split()[1] for line in run.stdout.splitlines() if line.endswith("... FAILED")]
        if (old and (run.returncode != 101 or not failed)) or (not old and run.returncode != 0):
            raise RuntimeError(label, run.stdout, run.stderr)
        print(label, "rejected by " + ", ".join(failed) if old else "passed", flush=True)
