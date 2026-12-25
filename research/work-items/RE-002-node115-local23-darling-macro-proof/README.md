# RE-002 #3929 · darling_macro consumer and the RPC Signed hash borrow

Component `vendored-crates`, baseline `5cf3a2fdd3549e75e72e6eb04f23200f0abf33c7`.
Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

The RPC writer needs a distinct Eip4844 layout. Reusing the five-way accessor
at 0x22da790 as a layout guide works for the three other non-Legacy cells
tested here. For Eip4844 it places the borrowed hash 64 bytes too early
and selects a different Once callback pair. All addresses and offsets below
are hexadecimal.

| RPC type | Cell from staged envelope | State | Hash field from writer RDI | Cold helper | Separate accessor cell / helper |
|---|---:|---:|---:|---:|---|
| 1 Eip2930 | f8 | 118 | a0 | 22f3858 | f8 / 22f3858 |
| 2 Eip1559 | 108 | 128 | b0 | 22f377d | 108 / 22f377d |
| 3 Eip4844 | 168 | 188 | 120 | 22f37c6 | 128 / 22f397c |
| 4 Eip7702 | 118 | 138 | c0 | 22f3933 | 118 / 22f3933 |

## Evidence and interpretation

The starting points are the tag records in
`research/work-items/RE-002-node115-local23-alloy-tx-macros-proof` and
the separate accessor in `research/work-items/RE-011-evm-envelope-hash-22da790`.
The new binding follows each RPC cell across the cold branch, staging
store and separate field writer to the borrowed arm of the shared key writer.
Replay reads the ELF directly, without catalogue offsets or comparison masks.

* 299df3c calls 22d9da0, which calls 22b32a0 at 22d9dbf. The signed offsets
  at 5e960c lead to the four tagged arms checked here. Each takes R14 from
  the staged value at RSP+2d0 and tests a dword at cell+20. On nonzero
  state the cold block passes R14 in RDI, then rejoins immediately after
  the branch. RSI points to RSP+2e0 except for type 3, where 22da610
  forms RSP+2d0. The helper rechecks the state. Its RCX table has two
  R_X86_64_RELATIVE entries at +18 and +20. R8 references a location
  pointing to std/src/sync/once.rs. See offline.log for the actual addends.
* The caller sets a zero byte and stores R14 eight bytes later in a
  record at RSP+140. The called writer saves RDI in RBX and adds the
  field offset shown above. It passes this address in RCX beside the
  four-byte key at 459eb4 to 2595d80. At 2595df2 zero selects the pointer
  at +8, forwarded in RDI to 298c550. This links the cached address to
  the outgoing hash independently of the initializer's inferred name.
* The direct-index table at 5e9620 belongs to a separate accessor.
  Its type 3 arm uses +128 and passes object+10 in RSI. Its vtable
  642d5f0 differs from the RPC helper's 642d550. The observations support
  different payload representations. The concrete generic types remain open.

## Source boundary

Under `src/node115-db/vendor`, both MIT darling_macro packages (0.23.0
and 0.24.1) are host proc macros with identical src/lib.rs. They delegate
FromDeriveInput, FromVariant and FromMeta to separately pinned darling_core
versions. Each matching darling facade reexports the macros. The licensed
alloy-tx-macros-2.6.1 candidate requests darling 0.23. Its EnvelopeArgs
parser uses those derives to flatten the variant kind and read the ty
attribute as a byte. The serde expansion formats that value as a hex tag.
The four names and tags agree with alloy-consensus-2.1.1 transaction/envelope.rs.
Its signed.rs independently predicts a borrowed self.hash() backed by
OnceLock. The observed TaggedTxTypes identifier differs from the candidate
borrowed TaggedTxTypesRef expansion. This source comparison establishes
neither a coherent target build nor the presence or version of darling_macro
in the original build. No release among 0.21.3, 0.23.0, 0.24.0 and 0.24.1
is authenticated by these calls. Legacy, initializer internals, runtime
behavior and full build closure remain outside this result.

## Offline replay

Python 3 with Capstone 5 (tested 5.0.7) and pyelftools (tested 0.33).
From the repository root with work/ present run

```sh
python3 -B research/work-items/RE-002-node115-local23-darling-macro-proof/verify.py >work/recheck
diff -u research/work-items/RE-002-node115-local23-darling-macro-proof/offline.log work/recheck
(cd research/work-items/RE-002-node115-local23-darling-macro-proof && shasum -a 256 -c MANIFEST.sha256)
```

The verifier pins the ELF and the ordered SHA-256 of concatenated binary
source digests in read order. Each control flips bit 3 in the local copy
of a pointer store displacement, moving it onto the tag byte. All four
still decode and fail the independently derived field-offset check.
No target execution or compilation. No milestone change.
