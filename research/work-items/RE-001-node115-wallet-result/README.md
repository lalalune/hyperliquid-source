# RE-001 · Wallet result handling on node #115

Foundation utilities [#3906](https://github.com/lalalune/hyperliquid-source/issues/3906).
Linux x86-64 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The registry at `90e0963d5bc14d6950d6cc3f4abd5d0ef5c54b24` has no
overlap with the 20 functions below. The existing [first caller](../RE-001-node115-loc-edge-43d0d7d/),
[second caller](../RE-001-node115-loc-edge-43d4f8d/) and
[shared operation](../RE-001-node115-loc-edge-1588912/) locate two
wallet.rs lines. Which conditions select the operation and when does
the caller commit a result?

## Observed behavior

Twenty complete .text FDEs have the same ordered checks and result stores.
At 0x43d0cc0, the output pointer is in RDI, the record pointer in RSI,
the expected marker in DL, the comparison context in RCX and the input
to the shared operation in R8. The marker and word offsets in the record
vary. The context offsets are constant.

| First failing condition | Cleanup tag |
| --- | ---: |
| Record byte differs from DL | 147 |
| Low bit at context +24 is set | 21 |
| Record word differs from the 64-bit word at context +16 | 96 |
| The first 64-bit context word is nonzero | 144 |

An early exit saves a u16 tag on the stack, clears the output's first
word, calls 0x44e0810 and returns the output pointer. The payload is
untouched. On the other path the direct preparation call returns a tagged
value. Tag 1 leads to the unwrap failure at `base/src/wallet.rs:38:55`.
Success copies bytes 1 through 32 to a temporary. The indirect call
through 0x64e1390 receives the payload address at output +8, the saved
input and the temporary. Only after it returns does the caller write
one to the output's first word.

The [safe Rust implementation](../../../src/node115-base/src/wallet_result.rs)
exposes the two fields, their comparison context and a caller-owned slot.
It accepts a preparation function, payload writer and rejection constructor.
The [Rust tests](../../../src/node115-base/tests/wallet_result.rs) cover
2,048 combinations including all flag bytes, competing failures, high
bits, unchanged payloads and three unwind paths. The callbacks operate
on synthetic inputs only. The tag meanings and field names are local
descriptions of these comparisons.

## Comparison

[roots.rs](roots.rs) instantiates the production routine for 13 observed
field pairs. Each has borrowed and copied word variants. The 168/181
pair at 0x442cdc0 requires the load from the context first. The initial
copied form disagreed in 13 positions. The other 19 callers require the
record load first. Both variants stay in the experiment. The layout
probes give opaque calls Rust ABI signatures and model the observed
error storage. They compile to relocatable objects only.

[rebuild.py](rebuild.py) searches all complete .text FDEs of the compiler
sizes and fixed eight-byte prefix. It checks the 26 compiler functions,
including every same-width alternative for each hit. One variant per
hit survives. Each mask is exactly four bytes from an object relocation
with addend -4. The object message, error vtable size and alignment,
drop and Debug roles, and the local unwrap site are checked separately.
The source location maps to the earlier wallet.rs observation.

| Body size | Count | Compared |
| ---: | ---: | ---: |
| 237 | 18 | 4,266 |
| 243 | 2 | 486 |
| Total | 20 | 4,752 |

The [compiler bytes](unlinked.bin) match 3,984 positions. The nine
shared references per caller raise the count to 4,692. Pairing each
caller with a separate function resolves the last 20 references.
The [placed bytes](placed.bin) match all 4,752 positions without masks.
Each displacement is predicted from other functions before testing the
caller. No caller bytes are substituted.

* 0x36aaf10 and 0x3d37d70 agree on the eight wallet, data, panic and
  unwind references. The import points at 0x1588750 and its own source
  location reads `base/src/wallet.rs:31:66`. The error vtable has size 24,
  alignment 8 and a drop pointer to 0x3f41600.
* Two [independent error paths](../RE-006-twap-slice-115/) at 0x5a305e0
  and 0x5a33760 materialize a u16 tag on the stack and call 0x44e0810.
  Both identify the same cleanup destination.
* The preparation call has 21 plausible targets. The separate 0x3d37d70
  caller leads to 0x46e2460. A scan for that 564-byte helper with its
  22 decoded reference fields cleared finds 21 bodies. All agree on 20
  destinations and six relative jump targets. Each has a different
  initial callee and jump table. The 20 measured callers use all 20
  non-anchor bodies. Observing that bijection does not tell us how to
  predict the individual assignments.

### How the last field was resolved

The [separate recovery paths](../RE-010-node115-action-signer-entry/)
led to a second family. Starting at the next 16-byte boundary after each
compiler-sized wallet body gives a distinct 311- or 317-byte FDE. It
compares exactly the same fields and selects the same four codes in DI
instead of AX. It returns the rejection code directly. Its success path
calls a preparation helper and then uses the distinct slot 0x64e0ad8.
Both families have their own 21 consecutive relative relocations. The
remaining slots 0x64e8f08 and 0x64e8d80 point to 0x3d37d70 and 0x3d38530.
The table orders differ.

For example, the next aligned start after 0x43d0cc0 is 0x43d0db0.
Its field +72 resolves to 0x46e31e0, predicting the call at +101 in
the first function. For the longer bodies the corresponding offsets
are +78 and +107. This pairing rule was inferred from the same binary.
It withholds the wallet caller's displacement and uses the independently
decoded neighbor. It is a consistency check within this build.

All 400 substitutions of the other 20 preparation bodies pass with that
one field masked and fail the final comparison. This includes calls with
identical record layouts. The comparison preserves the intermediate
single-mask scores.

[comparison.json](comparison.json) includes exact FDE and compiler
hashes, the alternative comparisons, every operand, the witnesses and
the entire helper set. Redirecting each placed reference by eight bytes
and changing the first tag or branch always fails. The separate
[tests](../../../tests/test_wallet_result_115.py) verify the other
branches too. The first test read the long comparison displacement one
byte early. It now checks the complete load, tag and comparison encoding.
[Offline excerpts](offline.log) retain both the failure and the rerun.

The 20 registrations cover this shared wallet result logic only. The
originating generic type names, full context and error layouts, preparation
and wallet implementations, cleanup internals, data section identity and
unwind tables remain unresolved. The other callers, paired FDEs, wallet
operation and 21 preparation helpers receive no new coverage. The
Foundation identity gate remains open.

## Reproduction

Run from the repository root with the pinned artifact and cached crates.

```sh
p=research/work-items/RE-001-node115-wallet-result
d=$(mktemp -d work/wallet-result.XXXXXXXX)
export PYTHONPATH=.:tools PYTHONDONTWRITEBYTECODE=1
for run in a b
do
    bash "$p/build.sh" "$d/$run"
    python3 -B "$p/rebuild.py" "$d/$run"
done
cmp "$d/a/fields.o" "$d/b/fields.o"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR="$PWD/$d/tests" cargo +1.95.0 test -j2 --locked --offline \
    --manifest-path src/node115-base/Cargo.toml
python3 -B -m pytest -q --tb=short tests/test_wallet_result_115.py
make doctor verify reproduce catalogue-check
```

No node or visor execution, wallet material, network access or chain action
is needed for the experiment.
