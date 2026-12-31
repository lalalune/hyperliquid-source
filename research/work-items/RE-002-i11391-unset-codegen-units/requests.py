#!/usr/bin/env python3
"""Records and #115 FDEs reproduced by requests.sh builds: codegen-units = 16 against unset.

    python3 requests.py OUT [--write]

Uses the comparison of RE-002-i11391-codegen-units-sweep/cgu_compare.py unchanged."""
import collections
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-002-i11391-codegen-units-sweep"))
import cgu_compare as C  # noqa: E402

C.UNITS = ("16", "unset")


def main(argv):
    r = C.main_result(Path(argv[0]))
    gain, loss = collections.Counter(), collections.Counter()
    for line in r["dependent"]:
        crate, pat = line.split()[3], line.split()[2]
        (gain if pat == "01" else loss)[crate] += 1
    doc = {u: {k: r["per_unit"][u][k] for k in ("records_reproduced", "fdes_matched", "fde_bytes_matched", "cgus_per_crate")} for u in C.UNITS}
    doc.update(only_unset=dict(sorted(gain.items())), only_16=dict(sorted(loss.items())), record_patterns=r["record_patterns"], dependent=r["dependent"])
    print(json.dumps({k: v for k, v in doc.items() if k != "dependent"}, indent=1, sort_keys=True))
    if "--write" in argv:
        (HERE / "requests.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    return doc


if __name__ == "__main__":
    main(sys.argv[1:])
