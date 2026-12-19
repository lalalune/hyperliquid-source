"""RE-002 vendored-crates p16: negative control for the FixedBytes<32> visit_seq packet. Builds the same harness with
other codegen-unit counts (CARGO_PROFILE_RELEASE_CODEGEN_UNITS overrides the Cargo.toml value) and prints the size of the
instance and whether it still equals #115 outside relocation fields. Usage: sweep.py. MIT licensed."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify  # noqa: E402


def one(units):
    with tempfile.TemporaryDirectory(dir=verify.ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0", RUSTFLAGS=verify.RUSTFLAGS,
                   CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units))
        for k in ("CARGO_ENCODED_RUSTFLAGS", "RUSTC_BOOTSTRAP"):
            env.pop(k, None)
        res = subprocess.run(verify.CARGO, env=env, cwd=HERE / "harness", capture_output=True, text=True)
        verify.check(res.returncode == 0, "build failed: " + res.stderr[-2000:])
        return verify.extract((Path(tmp) / "release" / verify.BIN).read_bytes())[verify.SEQ]


def main():
    (verify.ROOT / "work").mkdir(exist_ok=True)
    tgt = verify.Target((verify.ROOT / "artifacts/node/115/hl-node").read_bytes())
    start, end, _ = verify.FUNCS[0]
    captured = tgt.body(start, end)
    for units in (1, 4, 8, 16, 32):
        try:
            body, edges = one(units)
        except ValueError as exc:
            print("codegen-units=%d: no such symbol (%s)" % (units, str(exc)[:40]), flush=True)
            continue
        try:
            verify.compare(body, edges, captured)
            verdict = "equal outside relocation fields"
        except ValueError as exc:
            verdict = "differs: " + str(exc)
        print("codegen-units=%d: %d B against %d B, %s" % (units, len(body), end - start, verdict), flush=True)


if __name__ == "__main__":
    main()
