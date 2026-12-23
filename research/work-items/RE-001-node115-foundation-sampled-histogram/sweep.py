#!/usr/bin/env python3
"""Build the packet harness once per source variant of base/src/sampled.rs and compare SampledHistogram::observe with
node #115 0x15494d0: size and normalized instruction LCS (rip displacements and call targets replaced by X).
Usage: sweep.py NEW_DIR   (writes only below NEW_DIR; rustc 1.95.0, offline, locked, 16 codegen units)"""
import difflib, os, re, shutil, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
START, SIZE = 0x15494d0, 306


def dis(binary, start, size):
    out = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-M", "intel", f"--start-address={start:#x}",
                          f"--stop-address={start + size:#x}", str(binary)], capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+(.*)", line)
        if m:
            ins = re.sub(r"#.*|<[^>]*>", "", m.group(2)).strip()
            ins = re.sub(r"rip[+-]0x[0-9a-f]+", "rip+X", ins)
            rows.append(re.sub(r"0x[0-9a-f]{5,}|\b[0-9a-f]{5,}\b", "X", ins))
    return rows


def main():
    work = Path(sys.argv[1]).resolve()
    if work.exists():
        sys.exit(f"{work} must be new")
    rel = HERE.relative_to(ROOT)
    (work / rel).parent.mkdir(parents=True)
    (work / "src").symlink_to(ROOT / "src")
    copy = work / rel
    shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns("__pycache__"))
    node = dis(NODE, START, SIZE)
    variants = [("packet", HERE / "base/src/sampled.rs")] + [(p.stem, p) for p in sorted((HERE / "variants").glob("*.rs"))]
    for name, path in variants:
        shutil.copy(path, copy / "base/src/sampled.rs")
        target = work / ("target-" + name)
        env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL="0", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q", "--manifest-path",
                        str(copy / "harness/Cargo.toml")], check=True, env=env)
        binary = target / "release/sampled-histogram-harness"
        line = next(l for l in subprocess.check_output(["nm", "-S", str(binary)], text=True).splitlines()
                    if "SampledHistogram7observe" in l)
        start, size = (int(x, 16) for x in line.split()[:2])
        ours = dis(binary, start, size)
        sm = difflib.SequenceMatcher(None, ours, node, autojunk=False)
        equal = sum(b.size for b in sm.get_matching_blocks())
        print(f"{name:22} {size:4} B  {len(ours):3} insns  {equal:3}/{len(node)} normalized instructions equal")


if __name__ == "__main__":
    main()
