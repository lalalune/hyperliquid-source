"""Rebuild harness/ with rmp 0.8.15 (the lock of RE-015-i3909-cross-cgu-codec-placements) instead of the committed 0.8.14 and
compare the two AwsName visit_enum bodies and their callees with the node (negative result for the callee).

Static analysis only. Usage: variants.py  (needs cargo +1.95.0 and both rmp crates in the local cargo registry)
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify as v

NODE = ((0x14BE160, "visit_enum", 1223), (0x14BE630, "visit_enum", 2800), (0x14CEAE0, "unit_variant", None), (0x14B3080, "any_inner", None))


def report(binary: Path, label: str) -> None:
    data = (v.ROOT / v.TARGET_REL).read_bytes()
    node = v.Elf(data)
    e = v.Elf(binary.read_bytes())
    funcs = [(s["st_value"], s["st_size"], s.name) for s in e.elf.get_section_by_name(".symtab").iter_symbols() if s["st_size"]]
    for va, key, size in NODE:
        n = v.fde_end(data, va) - va
        nb = v.norm(node.read(va, n))
        best = max(((v.matched(v.norm(e.read(a, sz)), nb), sz) for a, sz, name in funcs
                    if key in name and (size is None or (v.VISIT in name and sz == size)) and abs(sz - n) < 64), default=(0, 0))
        print("%-10s %s %-12s node %d B / %d insns; best harness %d B, instructions-matched %d/%d" % (label, hex(va), key, n, len(nb), best[1], best[0], len(nb)))


def main() -> None:
    with tempfile.TemporaryDirectory(dir=HERE.parent, prefix=".re015-variants-") as td:
        work = Path(td) / "harness"
        shutil.copytree(HERE / "harness", work)
        lock = (work / "Cargo.lock").read_text()
        old = 'name = "rmp"' + chr(10) + 'version = "0.8.14"'
        v.require(old in lock, "rmp 0.8.14 not in the committed lock")
        env = dict(os.environ, CARGO_TARGET_DIR=str(Path(td) / "target"), RUSTFLAGS=v.EMIT_RELOCS)
        for label, text in (("rmp-0.8.14", lock), ("rmp-0.8.15", None)):
            if text is None:
                subprocess.run(["cargo", "+1.95.0", "update", "--offline", "-q", "-p", "rmp", "--precise", "0.8.15"], cwd=work, env=env, check=True)
            subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], cwd=work, env=env, check=True)
            report(Path(td) / "target/release" / v.BIN, label)


if __name__ == "__main__":
    main()
