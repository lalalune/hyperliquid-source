#!/usr/bin/env python3
"""Mutation controls for the publication model (review finding 1).

Each mutation breaks one #115-backed branch of publish.rs. The three
suites must pass on the unmodified source and fail under every mutation.
The source is patched in place and always restored; run from the
repository root. Never runs the captured node.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path.cwd()
CRATE = ROOT / "src/node115-db"
SOURCE = CRATE / "src/db_home/publish.rs"
SUITES = ["file_publication", "restore", "restore_publication"]

# (key, binary fact, old text, new text)
MUTATIONS = [
    ("M3", "0x150323b returns the primary after both preparations fail",
     "        fallback\n    } else {\n        primary\n    }",
     "        fallback\n    } else {\n        fallback\n    }"),
    ("M4", "0x1505add/0x15025e2: a non-UTF-8 parent selects the whole path",
     "        .filter(|parent| parent.to_str().is_some())\n", ""),
    ("M5", "0x1505b04/0x150260d/0x15030e7: DirBuilder mode 0x1ff",
     ".mode(0o777)", ".mode(0o700)"),
    ("M8", "0x1536403: a nonzero wait status is a runner error",
     "    if status.success() {", "    if true || status.success() {"),
    ("M9", "0x1505b25: a parent creation error returns before 0x15024a0",
     "Some(ensure_dirs(path).and_then(|()| self.write_bytes_to_file(&[], path, run)))",
     "Some(self.write_bytes_to_file(&[], path, run))"),
]


def run_suites(target):
    command = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--no-fail-fast"]
    for suite in SUITES:
        command += ["--test", suite]
    env = dict(os.environ, CARGO_TARGET_DIR=str(target))
    done = subprocess.run(command, cwd=CRATE, env=env, capture_output=True, text=True)
    log = done.stdout + done.stderr
    failed = sorted(line.split()[1] for line in log.splitlines()
                    if line.startswith("test ") and line.rstrip().endswith("FAILED"))
    passed = sum(1 for line in log.splitlines()
                 if line.startswith("test ") and line.rstrip().endswith(" ok"))
    return done.returncode, passed, failed


def main():
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "work/publication-mutations"
    original = SOURCE.read_text()
    results = []
    try:
        for key, fact, old, new in [("M0", "unmodified source", "", "")] + MUTATIONS:
            text = original
            if old:
                assert text.count(old) == 1, (key, old)
                text = text.replace(old, new)
            SOURCE.write_text(text)
            code, passed, failed = run_suites(target)
            results.append(dict(mutation=key, fact=fact, exit=code, passed=passed, failed=failed))
            print(f"{key} exit={code} passed={passed} failed={failed}", flush=True)
    finally:
        SOURCE.write_text(original)
    clean, *mutants = results
    assert clean["exit"] == 0 and not clean["failed"], clean
    assert all(r["exit"] != 0 and r["failed"] for r in mutants), mutants
    print(json.dumps(results, indent=1))
    print(f"mutations killed: {len(mutants)}/{len(mutants)}")


if __name__ == "__main__":
    main()
