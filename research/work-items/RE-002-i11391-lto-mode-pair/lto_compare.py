#!/usr/bin/env python3
"""Compare LTO-mode builds of the deps-wave-requests probe with its 250 registered #115 FDEs.

    lto_compare.py BUILD_ROOT            compare and check lto-modes.json
    lto_compare.py BUILD_ROOT --write    regenerate lto-modes.json
    lto_compare.py BUILD_ROOT BUILD_ROOT2 [--write]   also require a second build to agree

BUILD_ROOT holds one Cargo target dir per mode (off, false, thin, fat), built by
lto_build.sh with 16 codegen units and only CARGO_PROFILE_RELEASE_LTO changed.
A record is *reproduced* by a mode when some function emitted in that build is
relocation-qualified equal (tools/byte_progress.compare) to the #115 bytes of
the record's complete FDE, with the build's own relocation fields as the mask.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET = ROOT / "research/work-items/RE-002-node115-deps-wave-requests"
helper = runpy.run_path(str(ROOT / "research/work-items/RE-002-i3929-serde-content-visitor-census/census.py"))
MODES = ("off", "false", "thin", "fat")
MIN_UNMASKED = 36
OUT = HERE / "lto-modes.json"


def candidate_objects(build):
    """Loose deps/*.o plus every ELF member of every rlib (host and target crates alike)."""
    deps = Path(build) / "release/deps"
    out = [p.read_bytes() for p in sorted(deps.glob("*.o"))]
    for rlib in sorted(deps.glob("*.rlib")):
        for member in subprocess.check_output(["ar", "t", str(rlib)]).decode().split():
            if member.endswith(".o"):
                blob = subprocess.check_output(["ar", "p", str(rlib), member])
                if blob[:4] == b"\x7fELF":
                    out.append(blob)
    return out


def linked_names(build):
    """Function symbols defined in the linked `requests` executable of this build.

    In thin/fat mode the dependency rlibs hold LLVM bitcode and the loose per-crate
    objects that -C save-temps leaves in deps are not linked; only code whose
    symbol survives in the executable counts as linked.
    """
    exe = Path(build) / "release/requests"
    out = subprocess.check_output(["nm", "--defined-only", str(exe)]).decode().splitlines()
    names = {line.split()[2] for line in out if len(line.split()) == 3 and line.split()[1] in "tTwW"}
    require(names, "executable has no function symbols")
    return names


def all_loose_objects(build):
    """Every loose .o under deps, linked or not (the selection the original census used)."""
    return [p.read_bytes() for p in sorted((Path(build) / "release/deps").glob("*.o"))]


def main_result(build_root):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha256(data).hexdigest() == NODE, "target digest")
    text, _, _, frames = helper["load_node115_elf"](data)
    shift = text["offset"] - text["address"]
    doc = json.loads((PACKET / "census.json").read_bytes())
    records = doc["records"]
    lengths = {r["end"] - r["start"] for r in records}
    result = {"target_sha256": NODE, "packet": PACKET.relative_to(ROOT).as_posix(),
              "packet_census_sha256": sha256((PACKET / "census.json").read_bytes()).hexdigest(),
              "records": len(records), "record_bytes": sum(r["end"] - r["start"] for r in records), "modes": {}}
    per_record = {r["id"]: {} for r in records}
    def measure(blobs, key, keep=None, corrupt=False):
        by_len, count = {}, 0
        for blob in blobs:
            for names, body, rels in helper["object_functions_xindex"](blob):
                if keep is not None and not set(names) & keep:
                    continue
                count += 1
                if len(body) in lengths:
                    by_len.setdefault(len(body), set()).add((bytes(body), tuple(rels)))
        reproduced, raw_equal = 0, 0
        for r in records:
            a, b = r["start"], r["end"]
            require(frames.get(a) == b, "complete FDE")
            target = data[a + shift:b + shift]
            if corrupt:  # control: flip the low bit of the first byte of every target FDE
                target = bytes([target[0] ^ 1]) + target[1:]
            best = None
            for body, rels in by_len.get(b - a, ()):
                fields = [dict(offset=o, width=4, kind=k, addend=ad) for o, k, ad in rels]
                res = compare(body, target, fields)
                if res["relocation_qualified"] and (best is None or res["raw_equal_bytes"] > best):
                    best = res["raw_equal_bytes"]
            per_record[r["id"]][key] = best is not None
            if best is not None:
                reproduced += 1
                raw_equal += best
        return {"objects": len(blobs), "functions": count, "reproduced": reproduced,
                "reproduced_bytes": sum(r["end"] - r["start"] for r in records if per_record[r["id"]][key]),
                "raw_equal_bytes": raw_equal}

    by_frame_len = {}
    for a, b in frames.items():
        by_frame_len.setdefault(b - a, []).append(a)
    whole = {}

    def whole_image(blobs, keep):
        """Every #115 FDE that some linked function of this build equals under its relocation mask.

        Unbiased by the packet's thin-built selection: any FDE in the image counts.
        Functions need at least MIN_UNMASKED unmasked bytes and only PC32/PLT32/GOTPCREL(X)
        fields, as in the packet census.
        """
        seen, hit = set(), set()
        for blob in blobs:
            for names, body, rels in helper["object_functions_xindex"](blob):
                if not set(names) & keep:
                    continue
                body = bytes(body)
                key = (body, tuple(rels))
                if key in seen:
                    continue
                seen.add(key)
                if len(body) - 4 * len(rels) < MIN_UNMASKED or any(k not in (2, 4, 9, 41, 42) for _, k, _ in rels):
                    continue
                first = min((o for o, _, _ in rels), default=len(body))
                fields = [dict(offset=o, width=4, kind=k, addend=ad) for o, k, ad in rels]
                for a in by_frame_len.get(len(body), ()):
                    target = data[a + shift:a + shift + len(body)]
                    if body[:first] == target[:first] and compare(body, target, fields)["relocation_qualified"]:
                        hit.add(a)
        return hit

    for mode in MODES:
        build = build_root / mode
        whole[mode] = whole_image(candidate_objects(build), linked_names(build))
        control = measure(candidate_objects(build), "control-" + mode, linked_names(build), corrupt=True)
        require(control["reproduced"] == 0, f"corrupted targets still reproduced in {mode}")
        result["modes"][mode] = {"corrupted_first_byte_reproduced": control["reproduced"],
                                 "linked_functions": measure(candidate_objects(build), mode, linked_names(build)),
                                 "all_loose_objects": measure(all_loose_objects(build), "loose-" + mode)}
    patterns = Counter("".join("1" if v[m] else "0" for m in MODES) for v in per_record.values())
    result["loose_patterns"] = dict(sorted(Counter("".join("1" if v["loose-" + m] else "0" for m in MODES)
                                                   for v in per_record.values()).items()))
    result["pattern_order"] = list(MODES)
    result["patterns"] = dict(sorted(patterns.items()))
    result["only_one_mode"] = {m: [rid for rid, v in per_record.items() if v[m] and sum(v[x] for x in MODES) == 1]
                               for m in MODES}
    result["not_reproduced_by"] = {m: [rid for rid, v in per_record.items() if not v[m]] for m in MODES}
    union = set().union(*whole.values())
    result["whole_image"] = {
        "min_unmasked_bytes": MIN_UNMASKED,
        "fdes_matched": {m: len(whole[m]) for m in MODES},
        "bytes_matched": {m: sum(frames[a] - a for a in whole[m]) for m in MODES},
        "only_this_mode": {m: sorted(hex(a) for a in whole[m] if all(a not in whole[x] for x in MODES if x != m))
                           for m in MODES},
        "union": len(union),
    }
    return result


def main(argv):
    result = main_result(Path(argv[0]))
    text_out = json.dumps(result, indent=1) + "\n"
    if len(argv) > 1 and not argv[1].startswith("--"):
        # A second independent build root must give the identical comparison.
        again = main_result(Path(argv[1]))
        require(again == result, "second build root differs")
        print("second build root gives the identical comparison")
    if "--write" in argv:
        OUT.write_text(text_out)
    else:
        require(OUT.read_text() == text_out, "lto-modes.json differs from re-derived comparison")
    for m in MODES:
        print(m, json.dumps(result["modes"][m]))
    print("patterns", result["patterns"])
    print("only one mode", {m: len(v) for m, v in result["only_one_mode"].items()})
    w = result["whole_image"]
    print("whole image fdes", w["fdes_matched"], "bytes", w["bytes_matched"],
          "only", {m: len(v) for m, v in w["only_this_mode"].items()})


if __name__ == "__main__":
    main(sys.argv[1:])
