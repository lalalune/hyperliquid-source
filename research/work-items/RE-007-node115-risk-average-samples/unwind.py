#!/usr/bin/env python3
"""Compare the DWARF CFI program of node 115 FDE 0x447f950 with the built add_samples FDE.

Rebuilds the packet crate with the verify.py flags in a temporary directory, finds the
post-ThinLTO hl_avs_l1 object that defines add_samples, and prints both FDE programs from
readelf (binutils) with absolute pc values removed, then whether they are equal (ignoring
trailing DW_CFA_nop alignment padding, which depends on placement) and
whether both FDEs carry an LSDA pointer. The LSDA tables themselves are not compared.
Nothing here runs the captured node.
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402

START = 0x447f950


def program(text, pc_pattern):
    lines, on = [], False
    for line in text.splitlines():
        if " FDE " in line:
            on = re.search(pc_pattern, line) is not None
            continue
        if on:
            if not line.strip():
                break
            line = re.sub(r" to [0-9a-f]+", "", line.strip())
            lines.append(line)
    return lines


def main():
    target = subprocess.check_output(["readelf", "--debug-dump=frames", str(verify.TARGET)], text=True)
    want = program(target, r"pc=0*%x\.\." % START)
    crate = ROOT / "src" / "node115-risk-average-samples"
    with tempfile.TemporaryDirectory(prefix="node115-risk-cfi-") as temp:
        env = dict(os.environ, CARGO_TARGET_DIR=temp, RUSTFLAGS=" ".join(verify.MAIN_FLAGS))
        subprocess.check_call([*verify.CARGO, "--manifest-path", str(crate / "Cargo.toml")], env=env,
                              stderr=subprocess.DEVNULL)
        objs = sorted((Path(temp) / "release" / "deps").glob("hl_avs_bin-*.hl_avs_l1-*.rcgu.o"))
        obj = next(o for o in objs if b"11add_samples" in o.read_bytes())
        frames = subprocess.check_output(["readelf", "--debug-dump=frames", str(obj)], text=True)
        got = program(frames, r"pc=0+\.\.0+%x" % verify.Target().fde_extent(START))
    print("target FDE program (%d lines)" % len(want))
    for l in want:
        print("  " + l)
    print("built FDE program (%d lines)" % len(got))
    for l in got:
        print("  " + l)
    def ops(lines):
        out = [l for l in lines if not l.startswith("Augmentation data:")]
        while out and out[-1] == "DW_CFA_nop":
            out.pop()
        return out
    def lsda(lines):
        return [len(l.split(":", 1)[1].split()) for l in lines if l.startswith("Augmentation data:")]
    print("LSDA pointer bytes (target, built):", lsda(want), lsda(got))
    print("trailing DW_CFA_nop padding (target, built):", len(want) - 1 - len(ops(want)), len(got) - 1 - len(ops(got)))
    print("CFI programs equal outside the LSDA pointer value and trailing nop padding:", ops(want) == ops(got))
    return 0 if ops(want) == ops(got) and lsda(want) == lsda(got) == [4] else 1


if __name__ == "__main__":
    raise SystemExit(main())
