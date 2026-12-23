#!/usr/bin/env python3
"""Negative controls for the reload adapter, using a throwaway copy of the Rust sources."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


MUTATIONS = [
    ("trailing input ignored", "consumed != input.len()", "consumed > input.len()"),
    ("backstop order reversed", "for (user, deposit) in entries {",
     "for (user, deposit) in entries.into_iter().rev() {"),
    ("empty star discarded", "if let Some(star) = ss {",
     "if let Some(star) = ss.filter(|s| !s.mes.is_empty() || !s.approved.is_empty()) {"),
    ("little endian fs", "fee.fs.to_be_bytes()", "fee.fs.to_le_bytes()"),
    ("NaN payload discarded", "fee.fs.to_be_bytes()",
     "(if fee.fs.is_nan() { f64::NAN } else { fee.fs }).to_be_bytes()"),
    ("zero sign discarded", "fee.fs.to_be_bytes()", "(fee.fs + 0.0).to_be_bytes()"),
    ("blocked read as disabled", 'GrowthMode::Blocked => b"blocked"',
     'GrowthMode::Blocked => b"disabled"'),
    ("fee time discarded", "if let Some(stamp) = fee.lct {", "if let Some(stamp) = None::<Stamp> {"),
    ("deploy time replaced", "timestamp(state.deploy_time)?", "timestamp(state.last_settlement_time)?"),
    ("disabled tag reset", "from_tag(state.disabled_state)", "from_tag(0)"),
    ("m inferred from disabled tag", "m: state.m,", "m: state.disabled_state == 3,"),
]
CMD = ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j1", "--manifest-path",
       "src/dex-registry/Cargo.toml", "--test", "reload", "--", "--test-threads=1"]


def run(root, name, changed):
    proc = subprocess.run(CMD, cwd=root, text=True, capture_output=True,
                          env=dict(os.environ, CARGO_TARGET_DIR=str(root / "target"),
                                   CARGO_TERM_COLOR="never", CARGO_INCREMENTAL="1"))
    failures = re.findall(r"^test (\w+) \.\.\. FAILED$", proc.stdout, re.M)
    result = re.search(r"test result: \w+\. (\d+) passed; (\d+) failed;", proc.stdout)
    if (not result or int(result[1]) + int(result[2]) != 6 or int(result[2]) != len(failures)
            or bool(failures) != changed or proc.returncode != (101 if changed else 0)):
        raise RuntimeError(f"{name}: unexpected build/test result\n{proc.stderr}\n{proc.stdout}")
    print(f"{name}\t{proc.returncode}\t{result[1]}\t{result[2]}\t{','.join(failures) or '-'}")


if __name__ == "__main__":
    Path("work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="i3920-reload-", dir="work") as tmp:
        root = Path(tmp).resolve()
        for crate in ("dex-registry", "node115-date-time-display", "node115-hip3-disabled-record",
                      "node115-hip3-disabled-state-codec"):
            path = Path("src") / crate
            shutil.copytree(path, root / path, ignore=shutil.ignore_patterns("target", ".git"))
        oracle = Path("research/work-items/RE-007-i3920-dex-metadata-reader/oracle.tsv")
        (root / oracle).parent.mkdir(parents=True)
        shutil.copyfile(oracle, root / oracle)
        source = root / "src/dex-registry/src/reload.rs"
        original = source.read_text()
        print("case\texit\tpassed\tfailed\tfailing_tests")
        run(root, "unmodified", False)
        for name, before, after in MUTATIONS:
            if original.count(before) != 1:
                raise ValueError(f"patch context: {name}")
            source.write_text(original.replace(before, after))
            run(root, name, True)
        source.write_text(original)
        run(root, "restored", False)
