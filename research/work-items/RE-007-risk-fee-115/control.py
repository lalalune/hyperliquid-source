"""RE-007 #3916. Change only the order of the projected pair in safe Rust."""
import json
import os
from pathlib import Path
import subprocess
import sys

from build import CMD, FLAGS, OLD, ORACLE, ROOT, check, extract, module, prepare, sha


def main(work):
    check(work.parent == ROOT / "work", "use the same scratch directory as build.py")
    variant = work / "value_first"
    variant.mkdir(exist_ok=True)
    prepare(variant)
    source = variant / "src/main.rs"
    text = source.read_text(encoding="utf-8")
    for a, b in [("Option<(Mode, f64)>", "Option<(f64, Mode)>"),
                 ("(limit.mode, limit.value)", "(limit.value, limit.mode)"),
                 ("(Mode::Reduced, 5.0)", "(5.0, Mode::Reduced)"),
                 ("Some((mode, value))", "Some((value, mode))")]:
        check(text.count(a) == 1, "expected pair expression")
        text = text.replace(a, b)
    source.write_text(text, encoding="utf-8")
    env = dict(os.environ, CARGO_HOME=str(work / "home"), CARGO_TARGET_DIR=str(work / "target"),
               CARGO_INCREMENTAL="0", RUSTFLAGS=FLAGS)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    with (variant / "cargo.log").open("wb") as log:
        subprocess.run(CMD, cwd=variant, env=env, check=True, stderr=log)
    binary, body, edges = extract(work)
    check(body == (OLD / "body.bin").read_bytes(), "expected full prior candidate")
    check(edges[0][0] == 0x5f and len(edges) == 13, "prior displacement")
    reference = module(ORACLE / "verify.py", "fee_control_fixtures")
    inputs = "".join(f.line() + "\n" for f in reference.cases()).encode()
    result = subprocess.run([binary], input=inputs, capture_output=True, check=True)
    archive = json.loads((ORACLE / "records.json").read_text(encoding="utf-8"))
    check(sha(inputs) == archive["inputs"] and sha(result.stdout) == archive["paths"]["0x4487fa0"]["sha256"],
          "control changed behavior")
    print("value-first object", sha(body), body[0x5b:0x66].hex(), "prior body reproduced")
    print("value-first outputs", sha(result.stdout), len(inputs.splitlines()), "rows")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
