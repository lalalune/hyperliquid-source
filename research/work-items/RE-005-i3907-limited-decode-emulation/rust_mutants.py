#!/usr/bin/env python3
"""Rust-side mutation controls. Each edit of a source file under src/net-utils must fail the unit tests of
src/net-utils/src/tcp/typed/limited_decode_115.rs; the file is restored afterwards."""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
CRATE = ROOT / "src/net-utils"
TYPED, WRITE = "src/tcp/typed.rs", "src/tcp/write.rs"
READ = "let read = || decode_from_slice(bytes, standard().with_limit_bytes(limit)).map(|(v, _)| v);"
MUTANTS = (
    (TYPED, "no limit", READ, READ.replace(".with_limit_bytes(limit)", "")),
    (TYPED, "limit one higher", READ, READ.replace("(limit)", "(limit.saturating_add(1))")),
    (TYPED, "a suffix is an error", READ, READ.replace(".map(|(v, _)| v)", ".and_then(|(v, n)| (n == bytes.len()).then_some(v).ok_or(DecodeError::LimitExceeded))")),
    (TYPED, "input cut at the limit", READ, READ.replace("(bytes,", "(&bytes[..bytes.len().min(limit as usize)],")),
    (TYPED, "never in place", "maybe_block_in_place(read, blocking)", "maybe_block_in_place(read, false)"),
    (TYPED, "always in place", "maybe_block_in_place(read, blocking)", "maybe_block_in_place(read, true)"),
    (WRITE, "block_in_place on the other mode", "    if blocking {\n        tokio::task::block_in_place(f)", "    if !blocking {\n        tokio::task::block_in_place(f)"),
)


def main():
    killed = 0
    env = {"CARGO_INCREMENTAL": "0", "CARGO_TARGET_DIR": str(ROOT / "work/target"), **os.environ}
    for path, name, a, b in MUTANTS:
        source = CRATE / path
        orig = source.read_text()
        assert orig.count(a) == 1 and a != b, (name, orig.count(a))
        try:
            source.write_text(orig.replace(a, b))
            run = subprocess.run(["cargo", "test", "-j4", "--offline", "--locked", "--features", "async-tcp", "--lib", "limited_decode_115"],
                                 capture_output=True, text=True, cwd=CRATE, env=env)
        finally:
            source.write_text(orig)
        out = run.stdout + run.stderr
        if "could not compile" in out:
            raise SystemExit("mutant does not compile: %s\n%s" % (name, out[-3000:]))
        failed = [line.split()[1].split("::")[-1] for line in out.splitlines() if line.startswith("test ") and line.endswith("FAILED")]
        print("%s: %s -> %s" % (path, name, "fails " + ", ".join(sorted(failed)) if failed else "SURVIVED"), flush=True)
        killed += bool(failed)
    print("killed %d of %d Rust mutants" % (killed, len(MUTANTS)))
    return killed != len(MUTANTS)


if __name__ == "__main__":
    sys.exit(main())
