"""Sweep of batch 01 with Cargo features: build a committed harness with a feature set and compare it with open node #115 functions.

sweep_features.py OUT PLAN    PLAN has one build per line: HARNESS UNITS FEATURES [EDITS], FEATURES as "default", "a,b" or "-default,a,b"
EDITS names entries of edits.json. They are applied to a copy of the harness; an edit whose text is absent changes nothing and is not listed.
Same profile, empty allocator library and comparison as rematch/sweep.py. Build scripts need the real linker, so only the final link of
a binary fails (the allocator is missing); that error is not recorded. The feature set is stored behind the unit count, then the edits. Nothing compiled is run."""
import json, os, pickle, re, shutil, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-002-node115-harness-rematch-01/rematch"))
import match  # noqa: E402
import sweep  # noqa: E402
import target as T  # noqa: E402


def edited(out, harness, names):
    """A copy of the harness with the named edits; path dependencies that leave the harness become absolute."""
    source, copy = T.ROOT / "research/work-items" / harness, out / "edited"
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(source, copy, ignore=shutil.ignore_patterns("target"))
    edits, used = json.loads((HERE / "edits.json").read_text()), set()
    for path in copy.rglob("*.rs"):
        text = path.read_text()
        for name in names:
            for old, new in edits[name]["changes"]:
                if old in text:
                    text = text.replace(old, new)
                    used.add(name)
        path.write_text(text)
    for path in copy.rglob("Cargo.toml"):
        home = (source / path.relative_to(copy)).parent

        def absolute(m):
            to = (home / m[2]).resolve()
            return m[0] if to.is_relative_to(source.resolve()) else m[1] + str(to) + '"'
        path.write_text(re.sub(r'(\bpath *= *")([^"]+)"', absolute, path.read_text()))
    return copy, sorted(used)


def build(out, folder, units, features):
    names = features.split(",")
    args = ["--no-default-features"] if "-default" in names else []
    chosen = [n for n in names if n not in ("default", "-default")]
    if chosen:
        args += ["--features", ",".join(chosen)]
    env = dict(os.environ, CARGO_TARGET_DIR=str(out / "target"), RUSTFLAGS="-C save-temps --cap-lints allow", CARGO_INCREMENTAL="0",
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS=units, CARGO_PROFILE_RELEASE_LTO="thin", CARGO_PROFILE_RELEASE_OPT_LEVEL="3",
               CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="true", CARGO_PROFILE_RELEASE_DEBUG="0")
    shutil.rmtree(out / "target", ignore_errors=True)
    return subprocess.run(["cargo", "+1.95.0", "--config", sweep.CONFIG[1], "build", "--release", "--offline", "--locked",
                           "--target", sweep.TRIPLE, "-j4", *args], cwd=folder, env=env, capture_output=True, text=True)


def main(out, plan):
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    windows, _ = T.registry()
    free = T.free(windows)
    known = [(w["start"], w["end"]) for w in windows if w.get("dependency") != "native-libraries"]
    for line in Path(plan).read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        harness, units, features, *names = line.split()
        tag = "%s %s" % (units, features)
        folder = T.ROOT / "research/work-items" / harness
        if names:
            folder, names = edited(out, harness, names[0].split(","))
            tag += " " + ",".join(names)
        dest = out / (re.sub(r"\W+", "_", harness + "@" + tag) + ".pkl")
        if dest.exists():
            continue
        began = time.time()
        run = build(out, folder, units, features)
        done = match.Build(sorted((out / "target" / sweep.TRIPLE / "release/deps").glob("*.o")))
        votes = {}
        hits, again = done.run(free, votes, known)
        row = dict(harness=harness, units=tag, seconds=round(time.time() - began), error="" if run.returncode == 0 or "error: linking with" in run.stderr else run.stderr[-600:],
                   functions=done.emitted, distinct=len(done.funcs), uncompared=len(hits), bytes=sum(free[a] - a for a in hits),
                   partial=0, reproduced=len(again))
        dest.write_bytes(pickle.dumps(dict(row=row, hits=hits, votes=votes)))
        with open(out / "log.jsonl", "a") as log:
            log.write(json.dumps(row, sort_keys=True) + "\n")
        print(json.dumps(row, sort_keys=True), flush=True)
    shutil.rmtree(out / "target", ignore_errors=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
