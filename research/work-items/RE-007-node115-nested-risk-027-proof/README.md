# RE-007 #3916 · #115 physical override lookup for px

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT packet. Tested base 2d65fbbc2e27abef5b81df19bac953bd982b7eb6 plus
these files. No shared source or registration changes.

## Question and delta

How does the full asset select the value passed to both sides inside
the callback of src/node115-risk-mark-collect/px/src/pricing.rs?
The dependency-free px/Cargo.toml builds a stand-in in src/lib.rs.
Its TAG and synthetic quote are probe inputs. The separate pricing model
in RE-007-node115-part-risk-46-proof leaves lookup open. RE-014-funding-premium-115
documents the choice but stubs hash and probe. RE-006-node115-funding-premium-source
covers logical inputs. Here binding.rs joins the existing RE-014-u64-key-hash-115
fresh hash to a physical reverse bucket array and the actual child adjustment
callback. This is an offline adapter, with synthetic side returns.

## Observed

The fold loads RSI from capture +0x10, passes the asset in RDX and calls
through the RELATIVE slot 0x64e5f70. In 0x44d9060 RBP and stack +0x20
preserve the asset. For count above one the two words at RSI +0x38/+0x40
and RBP feed 0x47172c0. At 0x44d9185 the original context, hash result and
address of that saved asset enter 0x3ed2180.

* Context +8/+16 hold rows/count, +24/+32 control pointer/mask (decimal).
  A group starts at hash & mask. Sixteen bytes are compared with hash >> 57.
  For each matching lane in ascending order the index comes from
  ctrl - 8 * (1 + ((position + lane) & mask)). Out of range branches
  to 0x3ed2254 before key comparison. Row +8 at stride 24 compares the full
  key. Only after all candidates fail does 0xff end probing. Otherwise
  strides grow by 16 each group and the next position is masked again.
* A hit returns EAX=1 and RDX=index. The caller checks that index again
  at 0x44d918e. For count one the sole key is compared without hashing.
  A hit selects row +16 by address, so zero overrides survive. Empty
  and miss select context +0x148. Both calls receive the same stack
  address in RSI with book +0xa8 then +0xc8 in RDX. The normal accumulation
  path at 0x46a65eb compares the sum against the dereferenced word and
  takes 0x46a670c on unsigned equality or excess.

## Interpretation and limits

This binds an impact threshold to the risk price adjustment. Units, names,
valid table construction and Rust ABI are inferred or open. The projection
uses slices, power-of-two tables and a finite malformed-input guard.
Errors replace cold exits. The harness exercises candidate order and wrap
with constructed controls, including a forced tag collision, without claiming
a producer emitted those bytes. For seeds (1,2) and asset 2 the frozen hash
3060169812308438745 selects lane base 25 and tag 21. Slot 25 mismatches,
mirrored slot zero yields row 1 and threshold 125 instead of default 99.
Mock prices 120 and 130 with oracle 100 yield 0.25. Further cases cover
next-group hit, empty termination, zero override, corrupt index equal to
count and lazy zero-oracle bypass. No book traversal reconstruction here.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on Boat before sealing.
Upstream fast-forward failed on missing LFS owners.tsv.gz. Unrelated
untracked owner files were excluded. The child and reused hash inputs
had no diff against origin/main 5948fc7a9fe2dd2cb27e8f7298d284a8b0939e2f.
Replay from the repository root with Python 3.11+, Capstone 5.0.7,
pyelftools 0.32 and rustc +1.95.0, with work/ available.

```sh
p=research/work-items/RE-007-node115-nested-risk-027-proof
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: six .eh_frame records, complete linear decoding, 129
in-range jump destinations and 125 selected instruction checks. This
checks local edges, not reachability of every block. Changing the decoded
key displacement from 8 to 16 in a private byte copy fails the operand
check after digest validation. The Rust test rejects an invalid reverse
bucket before either side runs. No node execution, coverage or gate claim.

Runtime logs: offline.log records the static replay and two Rust test results.
