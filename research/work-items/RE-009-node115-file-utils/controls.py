#!/usr/bin/env python3
"""Negative controls: rebuild a scratch copy of the workspace with one source edit each and compare
every function of match.py with node #115. The packet sources are never modified.
Usage: controls.py SCRATCH_DIR. MIT."""
import glob, os, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import match  # noqa: E402

CONTROLS = [
    ("unmodified", []),
    ("no-rmp-helper", [("Ok(rmp(&data).map_err(", "let mut de = rmp_serde::Deserializer::from_read_ref(&data);\n"
                        "        de.set_max_depth(32);\n        Ok(T::deserialize(&mut de).map_err(")]),
    ("no-is_rmp-helper", [("if is_rmp(&path) {",
                           "if Path::new(&path).extension().is_some_and(|e| e.eq_ignore_ascii_case(\"rmp\")) {")]),
    ("result-without-question-mark", [("Ok(rmp(&data).map_err(|e| anyhow!(\"rmp_from_slice: {path}: {e}\"))?)",
                                       "rmp(&data).map_err(|e| anyhow!(\"rmp_from_slice: {path}: {e}\"))")]),
    ("plain-missing-file-error", [("crate::err!(\"missing file: {path}\")", "anyhow!(\"missing file: {path}\")")]),
    ("find-with-lines", [(".split(\x27\\n\x27)", ".lines()")]),
    ("remove-without-build-mode", [("std::fs::remove_file(path) {\n            let _ = arguments();",
                                    "std::fs::remove_file(path) {")]),
]


def main():
    scratch = os.path.abspath(sys.argv[1])
    ws, out = os.path.join(scratch, "ws"), os.path.join(scratch, "target")
    data = open(match.TARGET, "rb").read()
    text = next(s for s in match.sections(data) if s["name"] == ".text")
    src = open(os.path.join(HERE, "base/src/fu.rs")).read()
    for name, edits in CONTROLS:
        shutil.rmtree(ws, ignore_errors=True)
        for d in ("app", "base"):
            shutil.copytree(os.path.join(HERE, d), os.path.join(ws, d))
        shutil.copy(os.path.join(HERE, "Cargo.lock"), ws)
        toml = open(os.path.join(HERE, "Cargo.toml")).read()
        open(os.path.join(ws, "Cargo.toml"), "w").write(toml.replace("../../../", match.ROOT + "/"))
        s = src
        for a, b in edits:
            assert s.count(a) == 1, (name, a)
            s = s.replace(a, b)
        open(os.path.join(ws, "base/src/fu.rs"), "w").write(s)
        for o in sorted(glob.glob(os.path.join(out, "release/deps/*.o"))):
            os.remove(o)
        deps = subprocess.run(["bash", os.path.join(HERE, "build.sh"), out], check=True, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              env=dict(os.environ, FU_WORKSPACE=ws)).stdout.strip()
        objs = list(match.objects(deps))
        print("control %s" % name)
        for fn, pat, start, end in match.FUNCS:
            tgt = data[text["offset"] + start - text["address"]:text["offset"] + end - text["address"]]
            c = [(match.unmasked_equal(b, tgt, r), len(b)) for n, b, r in objs if pat in n]
            print("  %s: target %d B, rebuilt sizes %s, match %s"
                  % (fn, len(tgt), sorted({x[1] for x in c}), any(x[0] for x in c)))


if __name__ == "__main__":
    main()
