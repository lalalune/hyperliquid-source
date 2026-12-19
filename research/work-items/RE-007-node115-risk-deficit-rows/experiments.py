#!/usr/bin/env python3
"""Rebuild the deficit row collector with other codegen-unit counts for the rows crate (selection log).

  experiments.py CGU[,CGU..]

For each count the crate is copied to a temporary sibling directory under src/ (its relative
paths need that depth), [profile.release.package.rows] codegen-units is set, and every window
of packet.json is compared with node #115 exactly as verify.py does. The temporary directory is
removed afterwards. Nothing here runs the captured node.
"""
import importlib.util
import os
import shutil
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
spec = importlib.util.spec_from_file_location("verify", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

MARK = "[profile.release.package.rows]\ncodegen-units = 8\n"


def main():
    config = v.load_config()
    crate = ROOT / config["crate"]
    target = v.Target()
    temp = ROOT / "src" / ".node115-risk-deficit-rows-experiment"
    try:
        for cgu in sys.argv[1].split(","):
            shutil.rmtree(temp, ignore_errors=True)
            shutil.copytree(crate, temp)
            toml = (temp / "Cargo.toml").read_text()
            if MARK not in toml:
                raise SystemExit("unexpected Cargo.toml profile")
            (temp / "Cargo.toml").write_text(toml.replace(MARK, MARK.replace("= 8", f"= {cgu}")))
            funcs = v.build(temp)
            print(f"== rows codegen-units {cgu}")
            for item in config["windows"]:
                start = int(item["start"], 16)
                extent = target.fde_extent(start)
                try:
                    body, rel = v.pick(funcs, item)
                except ValueError:
                    print(f"  {item['start']} target {extent} B: no single built symbol (inlined)")
                    continue
                if len(body) != extent:
                    print(f"  {item['start']} target {extent} B built {len(body)} B: extent mismatch")
                    continue
                r = v.bp.compare(body, target.read(start, extent), v.strip(rel))
                print(f"  {item['start']} target {extent} B built {len(body)} B: "
                      f"relocation_qualified={r['relocation_qualified']} raw_equal_bytes={r['raw_equal_bytes']} "
                      f"non_relocation_differences={len(r['non_relocation_difference_offsets'])}")
            sys.stdout.flush()
    finally:
        shutil.rmtree(temp, ignore_errors=True)


if __name__ == "__main__":
    os.chdir(ROOT)
    main()
