# RE-002 · TCP deadline cleanup twins

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x2aaac50..0x2aaacc7 | 97 | 119 | 6 |
| 0x2c91ef0..0x2c91f7d | 121 | 141 | 6 |
| 0x2c92270..0x2c922f4 | 112 | 132 | 6 |
| 0x2c92940..0x2c929cd | 121 | 141 | 6 |
| 0x2c92e50..0x2c92ed4 | 112 | 132 | 6 |
| 0x2ca6cb0..0x2ca6d29 | 101 | 121 | 5 |

RE-001 registered these six complete FDEs against published RE-012
compiler sections without upgrading the raw bytes. This packet preserves
the same identities, offsets, symbols and source digests. The placement
inputs are separate caller and timer-drop records. The listener group
uses 0x2abc7e0 and the frame group uses 0x2ca0790. Three other callers
identify the two timed frame helpers in body and header order. The
larger consumer independently locates all four frame operations and the
cancellation drop. The cancellation method uses two of the measured
methods, identified without reading either body.

All 35 destinations agree with the initial RE-001 observations. The
comparison against that list is performed after the placements and the
unmasked comparison. The previous raw count was 664 of 786 bytes.
Individual shifts by eight yield 37 differences. The 79 other placements
yield 175 differences. All 786 one-bit changes are rejected. These six
local bodies alone are in scope. The reconstruction does not establish
the original application types, callers or complete executable.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-tcp-deadline-twins-link
base=82e38686d3cad7c1557226dec325c1ef7fe83b78
for rep in a b; do
    old=$(mktemp -d)
    git archive "$base" tools/byte_progress.py tools/elf_index.py \
        research/byte-windows.json research/byte-windows/ | tar -x -C "$old"
    (cd "$old" && PYTHONPATH=tools python3 -B - <<'PY'
import json
from pathlib import Path
import byte_progress
registry = byte_progress.load_registry(Path.cwd())
Path("windows.json").write_text(json.dumps(registry, separators=(",", ":"))+"\n")
PY
    )
    git archive "$base" \
        research/work-items/RE-012-node115-frame-read/rebuilt.hex \
        research/work-items/RE-012-node115-frame-read/records.json \
        research/work-items/RE-012-node115-async-greeting/rebuilt.hex \
        research/work-items/RE-012-node115-async-greeting/records.json \
        research/work-items/RE-012-node115-chunk-write/rebuilt.hex \
        research/work-items/RE-012-node115-chunk-write/records.json \
        research/work-items/RE-001-node115-foundation-fde-twins/windows-dependency.json | tar -x -C "$old"
    python3 -B "$p/rebuild.py" --registry "$old/windows.json" --input-root "$old"
done
python3 -B "$p/verify.py" --registry "$old/windows.json" --input-root "$old"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change type is non-UI. [Comparison](linked-comparison.json)
records all field destinations and control hashes.
[Offline log](offline.log) records both replays, hashes and
negative checks. No node execution or network activity was used.
