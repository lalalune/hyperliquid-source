# RE-002 · Wave 20 A reader payloads

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Rebuild nine Option::deserialize and two
MapAccess::next_value_seed methods. All [windows](windows.json)
retain their [Wave 20 A](../RE-005-node115-wave20-serde-json-a-census/)
IDs. Check the original compiler sections and relocation
geometry. Strip only LLVM suffixes for the census lookup and
retain the full names and aliases for six compiler sections.

## Separate data discrepancy

The compiler read.rs location is **597, column 9**. The
disjoint node reader paths agree on **570, column 9**.
The [comparison](linked-comparison.json) preserves the mismatch
in `anchors.position_difference`. The compiler path length
depends on the local Cargo directory. Verify the signed target
path length of 60 and its suffix. Apply the position address
from independent reader evidence for the code comparison.
The [release survey](../RE-002-node115-serde-json-release-sites/)
found 1.0.149 through 1.0.152 compatible with the observed
positions. This code comparison uses the census probe and
leaves original release, location data equality and payload
types open.

## Disjoint evidence

* Check eleven separate callers. Verify the 303-byte
  [lookahead](../RE-002-node115-json-container-lookahead-link/)
  at 0x1dbe700, 71-byte error and 102-byte peek_error
  [reader helpers](../RE-002-node115-json-reader-error-copies-link/).
  The lookahead supplies peek_error, the reader location and
  overflow slot. For Option follow the error call and
  overflow sequence at 0x22a2da0. Confirm both helper paths
  use the same error construction. A prior
  [Option comparison](../RE-002-node115-json-option-visitors-link/)
  used 0x22a2ca0 as an uncredited witness. It is measured here
  and excluded from placement.
* Exclude all Wave 20 A census extents from the payload
  search. Inspect 45,311 separate FDEs of 400 to 12,288
  bytes for paired calls to peek_error and the overflow slot.
  Keep 1,014 direct candidates. Among 205 separate 203-byte
  adapters one calls a direct candidate. Include that adapter.
* Freeze all bindings and candidates before checking any
  measured code. Each method selects one payload by whole-body
  comparison. Ten select direct candidates and one selects
  the extra adapter. No other helper or payload receives
  additional credit.

## Results and controls

The bytes of `mismatches_hex` count unequal bytes per trial
in sorted pool order. The 11,154 losing trials give 38,505
differences. Compiler bodies agree on 2,897 bytes. Applying
22 PLT32, 11 PC32 and 11 GOTPCREL fields gives **3,063
of 3,063** with no masks. CIE and FDE checks pass. No LSDA
is attached. Shifting each binding by eight gives 46
differences. The 275 alternate bindings fail with 928
differences. Every shifted start and single-byte compiler
perturbation fails comparison or invalidates a relocation.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached inputs
for the Wave 20 A harness.

```sh
set -e
p=research/work-items/RE-002-node115-json-reader-payloads-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained Wave 20 A compiler
roots. Neither node nor harness ran. Other serializers, helper
bodies, data placement and whole-ELF equivalence remain open.
