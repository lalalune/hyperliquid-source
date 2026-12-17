"""Recheck the original lower-half RE-010 probes behind relocation wave 2."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import digest, load_registry, require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKETS = {
    "drops-wave2": {0x2CA2D10, 0x2C87230, 0x2C8B060, 0x2C8C860},
    "drops-wave3": {0x2C8BF50, 0x2300E30, 0x2C8DAA0, 0x23025C0},
    "drops-wave4": {0x2CA0220, 0x2C9FF60},
    "l1map-collect": {0x2CFC3E0},
}


def rebuild(folder):
    spec = importlib.util.spec_from_file_location("probe", folder / "verify.py")
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        # Each original verifier builds under separate a/ and b/ targets.
        probe.WORK = Path(tmp)
        probe.main()


def main():
    print(HERE.name, SHA)
    image = load_image(expected=SHA)
    registry = load_registry(ROOT)["windows"]
    (ROOT / "work").mkdir(exist_ok=True)
    total = 0
    for suffix, starts in PACKETS.items():
        folder = HERE.parent / ("RE-010-i3919-exchange-begin-block-" + suffix)
        print(folder.name)
        rebuild(folder)
        evidence = str(folder.relative_to(ROOT) / "bindings.json")
        records = json.loads((folder / "bindings.json").read_text())["records"]
        code = bytes.fromhex((folder / "rebuilt.hex").read_text())
        prior = [w for w in registry if w.get("prior_candidate", {}).get("evidence") == evidence]
        require(len(prior) == len(starts) and {w["start"] for w in prior} == starts, "changed prior set")
        for active in prior:
            original = active["prior_candidate"]
            start, end = image.exact_fde(active["start"])
            row, = [r for r in records if r["start"] == start]
            size = end - start
            total += size
            at = image.offset(start)
            linked = image.blob[at:at+size]
            src = row["source_offset"]
            body = code[src:src+size]
            require(active["end"] == end == row["end"], "extent")
            require(original["source"]["body_sha256"] == digest(body), "unlinked source")
            require(active["target_body_sha256"] == digest(linked), "target")
            for key in ("target", "component", "start", "end", "id", "target_body_sha256"):
                require(original[key] == active[key], "changed " + key)
            for site in row["direct_callers"]:
                image.fde(int(site, 16))
            print("verified prior", hex(start), size, "bytes", row["direct_callers"])
    print("Verified 11 original builds covering", total, "bytes. No new windows.")
    subprocess.run([sys.executable, "-B", "-m", "unittest", "-v",
                    "tests.test_exchange_three_bodies_115.ExchangeThreeBodies.test_begin_block_l1map_collect",
                    *["tests.test_exchange_three_bodies_115.ExchangeThreeBodies.test_begin_block_drops_wave" + str(i)
                      for i in (2, 3, 4)]], cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
