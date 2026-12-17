"""Build committed harnesses and compare every compiled function with every uncompared or partly equal node #115 function.

sweep.py OUT UNITS HARNESS...    HARNESS is a directory below research/work-items; results go to OUT/*.pkl, one row per build to OUT/log.jsonl

Cargo uses the committed lockfile and the local crate cache (run `cargo fetch --locked` first if a crate is missing). The C allocator is
replaced by an empty library and the link step is skipped: only Rust objects are read, and nothing that is compiled here is run.
The release profile is forced to the settings of the node build: opt-level 3, thin LTO, overflow checks. UNITS sets codegen-units."""
import json, os, pickle, shutil, subprocess, sys, time
from pathlib import Path
import match, target as T

TRIPLE = "x86_64-unknown-linux-gnu"
CONFIG = ['target.%s.linker="/usr/bin/true"' % TRIPLE, "target.%s.jemalloc.rustc-link-lib=[]" % TRIPLE]


def main(out, units, harnesses):
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    windows, _ = T.registry()
    coverage = json.loads((T.ROOT / "research/catalogue/byte-coverage.json").read_bytes())["windows"]
    partial = {w["start"]: w["end"] for w in coverage if w["target"] == "node115" and not w["relocation_qualified"]}
    free = T.free(windows)
    known = [(w["start"], w["end"]) for w in windows if w["start"] not in partial and w.get("dependency") != "native-libraries"]
    env = dict(os.environ, CARGO_TARGET_DIR=str(out / "target"), RUSTFLAGS="-C save-temps --cap-lints allow", CARGO_INCREMENTAL="0",
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS=units, CARGO_PROFILE_RELEASE_LTO="thin", CARGO_PROFILE_RELEASE_OPT_LEVEL="3",
               CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="true", CARGO_PROFILE_RELEASE_DEBUG="0")
    for harness in harnesses:
        shutil.rmtree(out / "target", ignore_errors=True)
        began = time.time()
        run = subprocess.run(["cargo", "+1.95.0", *(x for c in CONFIG for x in ("--config", c)), "build", "--release", "--offline", "--locked",
                              "--target", TRIPLE, "-j2"], cwd=T.ROOT / "research/work-items" / harness, env=env, capture_output=True, text=True)
        build = match.Build(sorted((out / "target" / TRIPLE / "release/deps").glob("*.o")))
        votes = {}
        hits, again = build.run({**free, **partial}, votes, known)
        row = dict(harness=harness, units=units, seconds=round(time.time() - began), error="" if run.returncode == 0 else run.stderr[-600:],
                   functions=build.emitted, distinct=len(build.funcs), uncompared=sum(a in free for a in hits),
                   bytes=sum(free[a] - a for a in hits if a in free), partial=sum(a in partial for a in hits), reproduced=len(again))
        (out / (harness.replace("/", "__") + "@" + units + ".pkl")).write_bytes(pickle.dumps(dict(row=row, hits=hits, votes=votes)))
        with open(out / "log.jsonl", "a") as log:
            log.write(json.dumps(row) + "\n")
        print(json.dumps(row), flush=True)
    shutil.rmtree(out / "target", ignore_errors=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3:])
