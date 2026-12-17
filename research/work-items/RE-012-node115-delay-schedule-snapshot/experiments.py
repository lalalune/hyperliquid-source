"""One-change variants of the delay schedule snapshot model (controls for the README).

  python3 -B experiments.py OUTDIR

Each variant copies model/ into OUTDIR, applies textual edits, builds it with the same flags as build.sh
and prints the verify.py summary. The vendored paths are rewritten to this checkout.
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402

CONN = "node/src/connections.rs"
MAIN = "node/src/main.rs"
PM = "node/src/profiled_mutex.rs"
GUARD = "MutexGuard<\x27_, T>"
TIMED = """        let (result, _wait, _held) = self.timed(f);
        result
    }

    \x23[inline(always)]
    fn timed<R>(&self, f: impl FnOnce(&mut T) -> R) -> (R, f64, f64) {
        let measured = self.measure(|mut guard| f(&mut guard));
        self.profile.finish_sample(true, sampler::sample_one_in, measured)
"""
FLAT = """        let measured = self.measure(|mut guard| f(&mut guard));
        self.profile.finish_sample(true, sampler::sample_one_in, measured).0
"""
VARIANTS = [
    ("baseline", []),
    ("flag passed by value", [(CONN, "local: &bool) ->", "local: bool) ->"), (CONN, "|| *local {", "|| local {"),
                              (MAIN, "black_box(&true)", "black_box(true)")]),
    ("flag read first inside the closure", [(CONN, "lock.compute(move |state| {\n", "lock.compute(|state| {\n        let local = *local;\n"),
                                            (CONN, "|| *local {", "|| local {")]),
    ("no separate timed() tuple layer", [(PM, TIMED, FLAT)]),
    ("sample check without the allow argument", [(PM, "if allow && self.sample_timing {", "if self.sample_timing {\n            let _ = allow;")]),
    ("closure consumes the guard", [
        (PM, "pub fn compute<R>(&self, f: impl FnOnce(&mut T) -> R) -> R", "pub fn compute<R>(&self, f: impl FnOnce(%s) -> R) -> R" % GUARD),
        (PM, "fn timed<R>(&self, f: impl FnOnce(&mut T) -> R) -> (R, f64, f64) {\n        let measured = self.measure(|mut guard| f(&mut guard));",
         "fn timed<R>(&self, f: impl FnOnce(%s) -> R) -> (R, f64, f64) {\n        let measured = self.measure(f);" % GUARD),
        (CONN, "lock.compute(move |state| {", "lock.compute(move |mut state| {")]),
]


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    target = verify.TARGET.read_bytes()
    env = dict(os.environ, RUSTC_BOOTSTRAP="1", RUSTFLAGS="-Zshare-generics=no")
    for k, (name, edits) in enumerate(VARIANTS):
        work = out / ("v%d" % k)
        if work.exists():
            shutil.rmtree(work)
        shutil.copytree(PACKET / "model", work, ignore=shutil.ignore_patterns("target"))
        p = work / "Cargo.toml"
        p.write_text(p.read_text().replace("../../../../", str(ROOT) + "/"))
        for rel, old, new in edits:
            f = work / rel
            text = f.read_text()
            verify.require(text.count(old) == 1, "variant anchor: " + name)
            f.write_text(text.replace(old, new))
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "-q"], cwd=work, env=dict(
            env, CARGO_TARGET_DIR=str(out / "target")), check=True, stderr=subprocess.DEVNULL)
        models = verify.model_bodies(out / "target/release/hl")
        doc = verify.build(target, models)["functions"]["delay-schedule"]
        c = doc["comparison"]
        print(json.dumps({"variant": name, "model_bytes": doc["model"]["bytes"],
                          "model_instructions": c["model_instructions"],
                          "aligned_equal_instructions": c["aligned_equal_instructions"],
                          "residual_hunks": len(c["residual_hunks"])}))


if __name__ == "__main__":
    main()
