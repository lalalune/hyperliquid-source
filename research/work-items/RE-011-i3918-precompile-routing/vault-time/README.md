# RE-011 #3918 • 0x0802 second result word

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c. Component evm.
Independent MIT Rust in src/evm/src/address_reads/vault_time.rs and its
module declaration. The earlier tuple-admission packet stops at validation.

## Evidence

Change types: non-ui
Proof of change: missing function on base, 6272/6272 matches per build.
Test results: offline.log records debug and optimized comparisons and the locked crate test.
Runtime logs: before.log and offline.log. Only independent Rust ran.

From the repository root with the offline crate cache and tools in offline.log:

```sh
q=research/work-items/RE-011-i3918-precompile-routing/vault-time
bash "$q/replay.sh" >work/vault-time.log && diff -u "$q/offline.log" work/vault-time.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log run the first rustc harness command with only check.rs
added to the base. Coordinates in offline.log are ELF VAs. readelf checks
FDEs and relative slots. The 0x0802 table slot comes from dispatcher-placement.
At 0x38e0c29 the indirect call through 0x64e6e90 resolves to 0x44acdc0.
Three dwords at rsp+0x50/54/58 feed the conversion. check.py uses .text
file offset VA minus 4096 and extracts the scale factors, shifts and epoch
from the pinned bytes. No mask or target execution.

## Interpretation and limits

The arithmetic shift by 13 gives a signed year. Bits 4 through 12 supply
a one-based ordinal, leaving four flags unused. A nonpositive year moves
the prior year forward by whole 400-year cycles and subtracts 146097
days per cycle. Rust uses Euclidean leap counts instead. The two remaining
fields are interpreted as unsigned seconds and nanoseconds. Fractional
milliseconds truncate before addition. Signed cmovg clamps the combined
value. No validation of calendar fields occurs here. Extreme synthetic
fields test the arithmetic without implying reachable helper outputs.

The static projection follows the reciprocal multiplies on the selected
path. Reducing the final shift by one disagrees on 3244 vectors. The
clamp hides differences between negative intermediates. No full FDE
comparison, native ABI, helper implementation, registry or gate claim.
Next connect the two address inputs, lookup outcome and ABI stores.
