#!/usr/bin/env python3
"""Regression: rebuild.py --check must reject an empty MANIFEST.sha256."""
import hashlib, importlib.util, json, sys, tempfile, types
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-foundation-relocations-wave5"

def main():
    sys.modules.setdefault("byte_progress", types.ModuleType("byte_progress"))
    rr = types.ModuleType("replaced_rows"); rr.ReplacedRows = object
    sys.modules.setdefault("replaced_rows", rr)
    spec = importlib.util.spec_from_file_location("fw5_rebuild", PACKET / "rebuild.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    comp = {"summary": {"window_count": 0, "raw_equal_gain_bytes": 0,
                        "placed_reloc_count": 0, "newly_raw_equal_windows": 0,
                        "newly_raw_equal_bytes": 0}}
    with tempfile.TemporaryDirectory() as td:
        packet = Path(td)
        (packet / "specs.json").write_text("{}\n")
        (packet / "placed.bin").write_bytes(b"placed")
        (packet / "comparison.json").write_text(json.dumps(comp, separators=(",", ":")) + "\n")
        (packet / "evidence.md").write_text("evidence\n")
        (packet / "MANIFEST.sha256").write_text("")
        binary = packet / "fake.bin"; binary.write_bytes(b"fake")
        mod.PACKET_DIR, mod.SPECS_PATH = packet, packet / "specs.json"
        mod.TARGET_SHA256 = hashlib.sha256(b"fake").hexdigest()
        mod.find_target_binary = lambda explicit=None: binary
        mod.parse_elf_metadata = lambda elf: (0, 0, 0, 0, 0, set())
        mod.run_once = lambda *a: (comp, b"placed")
        mod.render_evidence = lambda c: "evidence\n"
        argv = sys.argv; sys.argv = ["rebuild.py", "--check"]
        try:
            try:
                mod.main()
            except RuntimeError as e:
                assert "MANIFEST.sha256 file set mismatch" in str(e), e
            else:
                raise AssertionError("empty manifest was accepted")
        finally:
            sys.argv = argv
    print("PASS empty manifest rejected")

if __name__ == "__main__":
    main()
