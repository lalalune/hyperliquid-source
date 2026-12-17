"""Negative controls for the shared fact checker in verify.py (2026-12-17 review fix).

Loads one packet's verify.py, puts a pre-fix rule back in memory and runs that
packet's check_facts on the pinned #115 image. Each mode must stop with FAIL:

  old-slot  a slot fact accepts any `call` mnemonic, as before the near-call check
  old-rule  only REX.B in byte 0 of a RIP-relative instruction counts as equivalent
  any-rule  old-slot, and every accepted mutant counts as equivalent, so only the
            decoded-identity check can stop the far call

Static only: the binary is read and decoded, never run. From the repository root:

  python3 -B research/work-items/RE-009-node115-restore-publication-staging/checker_controls.py \
      RE-009-node115-sidecar-reader old-slot
"""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MODES = ("old-slot", "old-rule", "any-rule")


def main():
    packet, mode = sys.argv[1], sys.argv[2]
    if mode not in MODES:
        raise SystemExit(f"mode must be one of {MODES}")
    spec = importlib.util.spec_from_file_location(
        "packet", ROOT / "research/work-items" / packet / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    base = module.base if hasattr(module, "base") else module
    img = base.Image(ROOT / "artifacts/node/115/hl-node")
    if mode in ("old-slot", "any-rule"):
        base.near_call = lambda i: i.mnemonic == "call"
    if mode == "old-rule":
        base.equivalent_rule = lambda i, offset, bit: (
            "rex_b" if offset == 0 and bit == 0 and i.rex and base.rip(i) is not None else None)
    if mode == "any-rule":
        base.equivalent_rule = lambda i, offset, bit: "any"
    try:
        module.check_facts(img)
    except SystemExit as stop:
        print(packet, mode, "->", stop)
        return
    raise SystemExit(f"FAIL: {packet} {mode} passed, so the control is dead")


if __name__ == "__main__":
    main()
