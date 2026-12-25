"""RE-002 vendored-crates p16: negative control for the FixedBytes<32> visit_seq packet. Builds the same harness with
other codegen-unit counts (CARGO_PROFILE_RELEASE_CODEGEN_UNITS overrides the Cargo.toml value) and prints the size of the
instances and whether they still equal #115 outside relocation fields. Usage: sweep.py. MIT licensed."""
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
        return verify.extract((Path(tmp) / "release" / verify.BIN).read_bytes())


def main():
    (verify.ROOT / "work").mkdir(exist_ok=True)
    tgt = verify.Target((verify.ROOT / "artifacts/node/115/hl-node").read_bytes())
    for units in (1, 3, 4, 5, 8, 16, 32):
        try:
            built = one(units)
        except ValueError as exc:
            print("codegen-units=%d: missing instance (%s)" % (units, str(exc)[:60]), flush=True)
            continue
        for start, end, name in verify.FUNCS:
            body, edges = built[name]
            try:
                verify.compare(body, edges, tgt.body(start, end))
                verdict = "equal outside relocation fields"
            except ValueError as exc:
                verdict = "differs: " + str(exc)
            print("codegen-units=%d %#x: %d B against %d B, %s" % (units, start, len(body), end - start, verdict), flush=True)


if __name__ == "__main__":
    main()
