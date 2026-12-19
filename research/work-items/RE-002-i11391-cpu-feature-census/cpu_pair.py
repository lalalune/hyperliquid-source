#!/usr/bin/env python3
"""Controlled target-cpu builds of a #115-matched function (zmij::to_decimal).

Only `-C target-cpu` changes between builds. All other options are the
RE-001-i11391-r6w12 O3 / overflow-checks recipe that reproduces both #115
windows 0x5d0e880..0x5d0eadb and 0x5d0eae0..0x5d0ed54 under relocation masks.

    python3 cpu_pair.py            rebuild and compare with cpu-pair.json
    python3 cpu_pair.py --write    regenerate cpu-pair.json

No target execution; rustc compiles the repository's licensed vendored source.
"""
from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
from census import classify, SHA256  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
SOURCE = ROOT / "src/node-runtime/vendor/zmij-1.0.23/src/lib.rs"
WORK = ROOT / "work/i11391-cpu-pair"
OUT = HERE / "cpu-pair.json"
WINDOWS = [(0x5D0E880, 0x5D0EADB), (0x5D0EAE0, 0x5D0ED54)]
CPUS = ["x86-64", "x86-64-v2", "x86-64-v3", "x86-64-v4"]
SWAR = {"0x5555555555555555", "0x3333333333333333", "0xf0f0f0f0f0f0f0f", "0x101010101010101"}
PROBE = "#[no_mangle]\npub fn probe_count_ones(x: u64) -> u32 {\n    x.count_ones()\n}\n"


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def target_bytes(image: bytes, start: int, end: int) -> bytes:
    elf = ELFFile(io.BytesIO(image))
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= start and end <= seg["p_vaddr"] + seg["p_filesz"]:
            off = seg["p_offset"] + start - seg["p_vaddr"]
            return image[off:off + end - start]
    raise ValueError(hex(start))


def functions(rlib: Path):
    names = subprocess.check_output(["ar", "t", str(rlib)]).decode().split()
    found = []
    for member in names:
        if not member.endswith(".o"):
            continue
        e = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", str(rlib), member])))
        for sym in e.get_section_by_name(".symtab").iter_symbols():
            if "4zmij10to_decimal" not in sym.name or sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            idx, base, size = sym["st_shndx"], sym["st_value"], sym["st_size"]
            body = e.get_section(idx).data()[base:base + size]
            mask = set()
            for s in e.iter_sections():
                if s["sh_type"] == "SHT_RELA" and s["sh_info"] == idx:
                    for rel in s.iter_relocations():
                        o = rel["r_offset"] - base
                        if 0 <= o < size:
                            if rel["r_info_type"] not in (2, 4, 9, 41, 42):
                                raise ValueError("unexpected relocation type")
                            mask.update(range(o, o + 4))
            found.append((sym.name, body, mask))
    return sorted(found)


def derive():
    image = TARGET.read_bytes()
    if sha(image) != SHA256:
        raise SystemExit("target SHA-256 mismatch")
    targets = [target_bytes(image, s, e) for s, e in WINDOWS]
    WORK.mkdir(parents=True, exist_ok=True)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows = []
    for cpu in CPUS:
        out = WORK / f"libzmij-{cpu}.rlib"
        cmd = ["rustc", "src/node-runtime/vendor/zmij-1.0.23/src/lib.rs", "--crate-name", "zmij", "--crate-type", "rlib",
               "--edition=2021", "--target", "x86_64-unknown-linux-gnu", "-C", "opt-level=3", "-C", "overflow-checks=yes",
               "-C", "debug-assertions=no", "-C", "codegen-units=16", "-C", "panic=unwind", "-C", f"target-cpu={cpu}",
               "-C", "relocation-model=pic", "-C", "embed-bitcode=no", "-o", str(out.relative_to(ROOT))]
        subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True)
        cands = []
        for name, body, mask in functions(out):
            feats = {}
            for _, _, mn, ops in md.disasm_lite(body, 0):
                g = classify(mn, ops)
                if g:
                    feats[g] = feats.get(g, 0) + 1
            match, near = [], {}
            for (s, e), t in zip(WINDOWS, targets):
                if len(t) != len(body):
                    continue
                diffs = [i for i in range(len(t)) if i not in mask and body[i] != t[i]]
                if diffs:
                    near[hex(s)] = diffs
                else:
                    match.append(hex(s))
            cands.append({"symbol": name, "length": len(body), "sha256": sha(body), "masked_bytes": len(mask),
                          "non_baseline_instructions": dict(sorted(feats.items())), "relocation_mask_equal_to": match,
                          "same_length_unmasked_difference_offsets": near})
        rows.append({"target_cpu": cpu, "command": cmd, "candidates": cands,
                     "windows_reproduced": sorted({m for c in cands for m in c["relocation_mask_equal_to"]})})
    # Control: a one-bit change in the first unmasked byte of each baseline match must fail.
    controls = 0
    base = next(r for r in rows if r["target_cpu"] == "x86-64")
    for name, body, mask in functions(WORK / "libzmij-x86-64.rlib"):
        for (s, e), t in zip(WINDOWS, targets):
            if len(t) == len(body) and all(body[i] == t[i] for i in range(len(t)) if i not in mask):
                i = next(i for i in range(len(body)) if i not in mask)
                bad = bytearray(body)
                bad[i] ^= 1
                if all(bad[j] == t[j] for j in range(len(t)) if j not in mask):
                    raise SystemExit("control failed")
                controls += 1
    # Calibration: LLVM lowering of u64::count_ones, the operation blake3
    # Hasher::merge_cv_stack (#115 FDE 0x160b0e0, registered raw-equal) performs.
    probe = WORK / "popcount_probe.rs"
    probe.write_text(PROBE)
    calibration = []
    for cpu in ("x86-64", "x86-64-v2"):
        obj = WORK / f"popcount-{cpu}.o"
        cmd = ["rustc", str(probe.relative_to(ROOT)), "--crate-type", "lib", "--edition=2021", "-C", "opt-level=3",
               "-C", f"target-cpu={cpu}", "--emit", "obj", "-o", str(obj.relative_to(ROOT))]
        subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True)
        e = ELFFile(io.BytesIO(obj.read_bytes()))
        sym = next(x for x in e.get_section_by_name(".symtab").iter_symbols() if x.name == "probe_count_ones")
        body = e.get_section(sym["st_shndx"]).data()[sym["st_value"]:sym["st_value"] + sym["st_size"]]
        ins = [(mn, ops) for _, _, mn, ops in md.disasm_lite(body, 0)]
        calibration.append({"target_cpu": cpu, "command": cmd, "length": len(body), "sha256": sha(body),
                            "popcnt": sum(mn == "popcnt" for mn, _ in ins),
                            "swar_masks": sorted(SWAR & {ops.split(", ")[-1] for _, ops in ins})})
    blake = target_bytes(image, 0x160B0E0, 0x160B39F)
    tins = [(mn, ops) for _, _, mn, ops in md.disasm_lite(blake, 0x160B0E0)]
    blake3_target = {"extent": ["0x160b0e0", "0x160b39f"], "sha256": sha(blake),
                     "popcnt": sum(mn == "popcnt" for mn, _ in tins),
                     "swar_masks": sorted(SWAR & {ops.split(", ")[-1] for _, ops in tins})}
    rustc = subprocess.check_output(["rustc", "-V"]).decode().strip()
    return {
        "schema": "re002-i11391-cpu-pair/v1",
        "target_sha256": SHA256,
        "source_sha256": sha(SOURCE.read_bytes()),
        "rustc": rustc,
        "windows": [{"start": hex(s), "end": hex(e), "sha256": sha(t)} for (s, e), t in zip(WINDOWS, targets)],
        "builds": rows,
        "bit_flip_controls_rejected": controls,
        "count_ones_calibration": calibration,
        "blake3_merge_cv_stack_target": blake3_target,
    }


def main(argv):
    doc = derive()
    text = json.dumps(doc, indent=1) + "\n"
    if "--write" in argv:
        OUT.write_text(text)
    elif OUT.read_text() != text:
        print("MISMATCH: cpu-pair.json")
        return 1
    for r in doc["builds"]:
        print(r["target_cpu"], "reproduces", r["windows_reproduced"],
              [(c["length"], c["non_baseline_instructions"]) for c in r["candidates"]])
    print("bit-flip controls rejected:", doc["bit_flip_controls_rejected"])
    for c in doc["count_ones_calibration"]:
        print("count_ones", c["target_cpu"], "popcnt", c["popcnt"], "swar", len(c["swar_masks"]))
    b = doc["blake3_merge_cv_stack_target"]
    print("#115 blake3 merge_cv_stack popcnt", b["popcnt"], "swar", len(b["swar_masks"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
