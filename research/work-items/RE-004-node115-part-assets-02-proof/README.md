# RE-004 #3908 · assets · timed quote on Linux x86-64 #115

Tested base d032b0fd2b33daa7382533c73e57dfc624779fd9. Sole target
artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Only static target reads. No milestone or registry changes.

## Question and changes

Can the guarded timestamp path and scalar suffix be rebuilt together, including
the output bytes preserved on failure? RE-014-price-core-115 scoped its
lib.rs and input_only_driver.rs to an already rounded word. Its frozen rows
and tests/adversarial.rs cover scalar boundaries. The gossip_bid caller in
action-dispatch models ordinary calendar inputs separately. Neither establishes
compiler identity for this owner. The current catalogue has zero overlapping
implementation rows and seed-candidates has no entries.

src/node115-price-core/timed adds an independent MIT Rust implementation
(lib.rs), offline Cargo manifest and lock, plus tests/boundaries.rs. The
nested package keeps the standalone no_std parent and its direct rustc
replay unchanged. It uses the actual node115-base BucketGuard and reexported
Chrono date, with the parent as a differential test dependency. The public
time implementation uses vendored Chrono 0.4.38. The build graph describes
this experiment only. The local patches resolve transitive build inputs
from existing vendored sources.

## Observations and interpretation

The verifier decodes actual .eh_frame records selected via work/index/node-115-fde.tsv.
The 617-byte owner [0x3be5790,0x3be59f9) has 147 reachable instructions
following both sides of conditional branches and normal call returns.
At 0x2c3271b a call through 0x64e6ac8 resolves here via RELATIVE.
The caller compares the returned word at rsp+0x20 to 0x1a2 before using
rsp+0x28. This is one caller, with no exhaustive xref claim.

A nonzero byte at +0 returns 0x18c before calendar conversion. The bucket
at +0x10 supplies two words to 0x14c2c50. The signed date and unsigned
seconds/nanoseconds compares reject a later bucket start with 0x18d.
0x162a290 returns the duration in RAX/EDX. After the signed subsecond
adjustment, the code adds seconds to nanos divided by 1e9, clamps at zero,
guards infinity and multiplies by 1000 before calling 0x63efe40.
The three RELATIVE bindings and callee hashes agree with the existing
RE-001-node115-foundation-bucket-timestamp, RE-002-node115-vendor-overflow-census
and RE-002-node115-compiler-builtins-arithmetic-link records. Chrono version
and symbol attribution remain ambiguous. The round helper adds the signed
predecessor of 0.5 and clears fractional bits. The tests distinguish
499999 ns from 500000 ns at an 8 ms period, including the final half-step.

Unsigned borrow at +0x28 minus +0x38 returns 0xc4. All three failures
write only the u16 tag. Success stores the price at +8 before the shared
tag store. Auction, occupied, start and floor are interpretations. The
reserved words carry no inferred semantics. The API models the accessed
prefix only. It assumes valid Rust values, a normal binary64 environment
and normal helper returns. No original type, clock source, unwind identity,
panic payload, dynamic reachability or auction lifecycle is established.

## Compiler result for coordinator review

The ordinary optimized out-parameter experiment produced 604 bytes with
different jump threading. A register-return enum also failed to model the
output stores. The retained safe mutable output and LLVM jump-threading
threshold zero produce 612 bytes, 146 instructions. These are experimental
parameters. Raw comparison at equal offsets gives 405 equal, 207 unequal
and 5 target-only bytes. Do not register a full FDE match.

| Target half-open candidate | Object offsets | Raw equal | ELF relocation fields |
|---|---|---:|---:|
| 0x3be5790..0x3be5950 | 0..0x1c0 | 388/448 | 15 × 4 |
| 0x3be595a..0x3be59e6 | 0x1c6..0x252 | 112/140 | 7 × 4 |

These are instruction-aligned subranges of one owner. All 500 fixed bytes
agree. Only actual PC32 and GOTPCREL disp32 fields are excluded. The verifier
checks all 19 literal loads at their consumed widths and all three call
bindings independently. It reads signed disp32 directly at the decoded
offset because Capstone 5.0.7 reports size 2 for some 0x66-prefixed forms.
No linked placement claim or machine-code patching. offline.txt retains both
full bodies in hex, relocation symbols, destinations and focused disassembly.

The remaining 29 target bytes versus 24 object bytes implement different
joins. At 0x3be5950 jae enters multiplication when 1.01 is ordered and at
least the factor. Otherwise the target copies floor from RAX to RCX and
jumps to the store. The object uses the inverse jb to store RAX directly.
On carry the target branches back to that floor copy. The object skips
the sum copy to RAX on carry. Both store the sum on noncarry and return
through the common tag path. The verifier checks both sequences separately.
The upper guard is outside the expected finite nonnegative elapsed domain.

## Offline replay

From the repository root with Python, pyelftools 0.32, Capstone 5.0.7,
GNU ar and Linux AMD64 Rust 1.95.0, run

```sh
p=research/work-items/RE-004-node115-part-assets-02-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" > work/price02-replay.txt
cmp "$p/offline.txt" work/price02-replay.txt
cargo +1.95.0 fmt --manifest-path src/node115-price-core/timed/Cargo.toml --check
```

The script uses two build jobs, locked offline release tests of both
manifests and cargo rustc with the exact options in offline.txt. It also
checks the emitted object against the archive member and links that archive
into a second boundary run. Tests cover guard priority including bypass of
an overflowing bucket, untouched error payloads, equality, rounding across
midnight, zero bucket and addition carry. Two corrupt object inputs invert
the occupied branch and redirect the carry edge. Both must fail comparison.
Only independently built Rust tests execute. No captured process runs.

On the tested base make doctor passed (analysis ready, exact rebuild
incomplete). make verify verified 39 imported files and pinned repositories,
then failed in tools/verify_packets.py on an unrelated digest mismatch for
src/node115-agent-erase-state/nonce.rs. Initial checkout f7af0efa5b also
failed verification on ../../../tools/node115_lu_bintableinit_caller_6sites.py.
No changes to those files. Integration suite and public PR checks remain
with the coordinator.
