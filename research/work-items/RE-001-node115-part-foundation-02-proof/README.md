# RE-001 #3906 foundation / NonceSetDe array prefix

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested tree based on 6990db6907c5f0c2f17abdb2401d9f75268feab0 with this patch.
Independent MIT Rust in src/node115-nonce-ring. The existing no_std lib.rs
checks adjacent words after provider success. Its target_vectors.rs covers
four storage cases. Neither models reader state. The new array_prefix.rs
and tests/array_prefix.rs use core only in production, with no Cargo dependencies.

## Observations

The [ordering evidence](../RE-001-node115-nonce-ordering/README.md) and
[reserve analysis](../RE-010-node115-l1-shared-closure/nonce-array-reserve/README.md)
supply the caller and count leads. This extends them through partial reads
and the two distinct depth edges. The verifier decodes PC-relative FDE fields
at 0x11596c8 and 0x10854f8 and checks complete linear decode lengths against
the indexed extents. See offline.txt for hashes, selected instructions and edges.

* 0x2923c4d calls 0x17ca720 with ten bytes NonceSetDe at 0x5ffd73.
  This misses the _ExtStruct comparison. With byte +0x20 equal to 1,
  0x17ca771 reads remaining length at +0x18. Empty takes 0x17ca7df
  (byte 0). Otherwise +0x10 advances and remaining falls by one.
* Fixarray uses the low nibble. Signed table offsets at 0x49f898 for
  dc/dd select 0x17cabe0 and 0x17cab58. Both unsigned short branches
  reach 0x17cac1f, adding **all remaining bytes** to the pointer and
  writing zero remaining before selecting byte 1. Neither touches depth.
  Complete counts use ROL DX,8 or BSWAP EBP and commit the cursor first.
* At 0x17ca946 zero depth branches to the call through 0x64df848.
  Otherwise DEC AX and the store to +0x22 precede JE at 0x17ca954.
  Depth one thus leaves zero and selects byte 8 even for count zero.
  Bytes 0, 1 and 8 reach status 1 at 0x17caeb9 and output +8 at
  0x17caedc. Greater depths reach the unsigned reserve clamp with
  the full count still in EBP. Zero count skips allocation.

## Interpretation and limits

The slice and u16 model the cursor and depth at those decisions.
ZeroDepth marks a call boundary only. None is an out-of-scope API result.
Cached markers, other marker families, helper behavior, full error objects,
element decoding, depth restoration and caller integration remain open.
No original code executed. The comparison uses static operand extraction
and hand-derived path semantics with independently encoded test counts.
It does not emulate the provider or establish compiler identity. No masks,
new byte windows or gate credit. Only the named reader is claimed.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32,
Rust 1.95.0 (59807616e). Seven release tests passed. Replay from repo root.

```sh
p=research/work-items/RE-001-node115-part-foundation-02-proof
mkdir -p work/f02
CARGO_TARGET_DIR=work/f02/target cargo +1.95.0 test --offline --locked --release -j2 --manifest-path src/node115-nonce-ring/Cargo.toml
python3 "$p/verify.py" >work/f02/replay
cmp work/f02/replay "$p/offline.txt"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: 268 matches across depths 0, 1, 2 and 65535, including
24 truncated cases, 4 absent markers and 240 complete headers. The probe
checks the suffix and its end address. Reversing JB to JAE in a private
reader copy at 0x17cabec failed the CFG check. An early reporting run
requested a nonexistent sample after all comparisons and raised ValueError.
The corrected sample uses the generated ab bytes and replay passes.

Runtime logs: [offline.txt](offline.txt) records disassembly, the control and
sample input depth/hex followed by remaining length, new depth and decision.
