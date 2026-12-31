#!/usr/bin/env python3
"""Negative relocation-qualified check for one #115 Listener::bind candidate.

This does not place or bind operands: the candidate is rejected by unmasked
bytes. Redirect controls demonstrate exactly which fields the comparison masks;
they are not evidence that a redirected operand is semantically valid.
"""
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(path for path in HERE.parents
            if (path / "artifacts/node/115/hl-node").is_file())
sys.path.insert(0, str(ROOT / "research/work-items/RE-012-node115-registry-keys"))
from replay import Object, compare, image, require, sha


def run(directory):
    summary = json.loads((directory / "summary.json").read_text())
    obj = Object(Path(summary["object"]))
    section = summary["section"]
    source = obj.data[section]
    tuples = list(obj.rela(section))
    relocations = [dict(offset=o, kind=k, addend=a) for o, k, a, _ in tuples]
    require(len(source) == summary["source_size"], "object extent")
    require(sha(source) == summary["source_sha256"], "object digest")
    projected = [{key: row[key] for key in ("offset", "kind", "addend")}
                 for row in summary["relocations"]]
    require(relocations == projected, "summary relocation tuples differ from Object.rela")

    im = image()
    native = summary["native"]["A"]
    start, end = im.exact_fde(native["start"])
    target = im.read(start, end - start)
    require((start, end) == (native["start"], native["end"]), "native FDE extent")
    require(sha(target) == native["sha256"], "native digest")
    comparison = compare(source, target, relocations)

    occupied = {i for row in relocations for i in range(row["offset"], row["offset"] + 4)}
    # Positive-control baseline: comparator must reject every unmasked mutation.
    mutations = 0
    for i in set(range(len(source))) - occupied:
        bad = bytearray(source)
        bad[i] ^= 1
        require(not compare(source, bad, relocations)["relocation_qualified"], "mutation control")
        mutations += 1
    # A relocation redirect is masked by design. Since unmasked bytes already
    # reject this candidate, no semantic redirect acceptance is possible here.
    redirects = 0
    for row in relocations:
        bad = bytearray(source)
        bad[row["offset"]] ^= 1
        require(compare(source, bad, relocations)["relocation_qualified"], "redirect mask control")
        redirects += 1
    require(not comparison["relocation_qualified"], "candidate unexpectedly requires semantic binding review")
    require(comparison["non_relocation_difference_offsets"], "negative lacks an unmasked difference")

    result = {
        "target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        "native": native,
        "candidate": {
            "source_size": len(source),
            "source_sha256": hashlib.sha256(source).hexdigest(),
            "relocation_count": len(relocations),
        },
        "comparison": comparison,
        "controls": {
            "unmasked_mutations_rejected_against_equal_baseline": mutations,
            "relocation_redirect_fields_confirmed_masked": redirects,
            "semantic_operand_binding": "not reached; unmasked byte mismatch rejects candidate",
        },
        "native_B": {
            **summary["native"]["B"],
            "status": "extent mismatch; compare not applicable",
        },
    }
    return result


if __name__ == "__main__":
    report = run(Path(sys.argv[1]).resolve())
    output = Path(sys.argv[2]).resolve()
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: report[k] for k in ("candidate", "comparison", "controls", "native_B")}, indent=2, sort_keys=True))
