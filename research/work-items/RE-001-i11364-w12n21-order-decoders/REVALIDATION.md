The initial replay rejected the revised unwind comparison tool introduced
in 3de0a64c07. That revision handles more native relocation relaxations.
The original manifest and input list remain in MANIFEST.original.sha256
and inputs.original.json. The new input list pins that one tool change.
No target measurements, matching rules or corruption controls changed.

Run `python3 -B research/work-items/RE-001-i11364-w12n21-order-decoders/replay.py` at the repository root to repeat
the comparison with two isolated build paths.

The first isolated run with the new comparator failed at import time.
Its new relaxation reader imports byte_progress.relaxation_bytes.
The isolated build now receives the exact byte_progress.py that provides it.
