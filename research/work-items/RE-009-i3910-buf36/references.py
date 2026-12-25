"""Post-prediction check of complete object groups with unchanged #3910 logic."""
from pathlib import Path
import json
import sys
import tempfile

sys.path.insert(0, "research/work-items/RE-009-i3910-storage-reference-check")
import verify
import refs


def run(deps):
    target = refs.Target()
    records = []
    for profile, starts in [("t16", [0x4779700, 0x582c410]), ("o2", [0x2337a10, 0x41d42a0])]:
        with tempfile.TemporaryDirectory() as stage:
            for pattern in ("probe.probe*.o", "probe.core-*.o", "probe.std-*.o"):
                files = sorted((deps/profile).glob(pattern))
                refs.require(files, "missing "+pattern)
                for file in files:
                    (Path(stage)/file.name).symlink_to(file.resolve())
            rows = refs.windows(stage, target, starts, None)
        refs.require([int(r["start"], 16) for r in rows] == starts, "whole match")
        for row in rows:
            verify.check(target, row)
            row["harness"] = "buf36-"+profile
            missing = [f for f in row["fields"] if f["class"] not in refs.SAME]
            print(row["start"], [(f["offset"], f["class"], f["compiled"].get("size")) for f in missing])
        records.extend(rows)
    return refs.best(records)


if __name__ == "__main__":
    result = run(Path(sys.argv[1]))
    print("PASS", verify.summary(result))
    Path(sys.argv[2]).write_text(json.dumps(result, indent=2)+"\n")
