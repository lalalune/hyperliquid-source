"""Post-prediction comparison only. Use complete post-ThinLTO codegen units from a single build."""
from pathlib import Path
import json
import sys
import tempfile

sys.path.insert(0, "research/work-items/RE-009-i3910-storage-reference-check")
import verify
import refs

ROOTS = [0x3d85960, 0x5b11010]


def run(deps, out):
    plans = json.loads((out/"prediction.json").read_text())["plans"]
    target = refs.Target()
    for keep in (False, True):
        with tempfile.TemporaryDirectory(dir=out) as stage:
            patterns = [f"alt_evm_decode_bin-*.alt_evm_decode-*.alt_evm_decode.*-cgu.{i:02}.rcgu.o.rcgu.o"
                        for i in (9, 11)]
            if keep:
                patterns.append("alt_evm_decode_bin-*.core-*.core.*-cgu.0.rcgu.o.rcgu.o")
            for pat in patterns:
                file, = deps.glob(pat)
                (Path(stage)/file.name).symlink_to(file.resolve())
            rows = refs.windows(stage, target, ROOTS, None)
        refs.require([int(r["start"], 16) for r in rows] == ROOTS, "one complete match per address")
        for row in rows:
            verify.check(target, row)
            misses = [f for f in row["fields"] if f["class"] not in refs.SAME]
            if keep:
                refs.require(not misses and row["body"] == plans[row["start"]]["placed"], "placement differs")
            else:
                refs.require(len(misses) == 11 and all("panicking" in f["compiled"]["undefined"] for f in misses),
                             "unexpected probe-only omissions")
            row["harness"] = "context35" if keep else "context35-omitted-core"
        print(rows[0]["harness"], verify.summary(rows))
        name = "records.json" if keep else "without-core.json"
        (out/name).write_text(json.dumps(rows, indent=2, sort_keys=True)+"\n")


if __name__ == "__main__":
    run(Path(sys.argv[1]), Path(sys.argv[2]))
