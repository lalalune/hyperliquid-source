# RE-002 #3929 · Reserve LTV division on Linux x86-64 node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Checked on base `d032b0fd2b33daa7382533c73e57dfc624779fd9`.
Coordinator candidate for exchange (borrow-lend), first-party Rust caller
`[0x4215700,0x42157f5)`, 245 bytes, SHA-256
`1d491cedb0859e783d59850f69d900c4b919acb018e0d802bcb1f258af3af383`.
No overlap in catalogue windows or extent mismatches on that base. Seeds
empty. FDE index 75744 agrees with the ELF header and frame record.
No registry or gate edits.

## What was missing

[The incoming-call audit](../RE-002-node115-whole-dep-compiler-builtins-proof/)
found the division site. [Reserve vote text](../RE-010-node115-reserve-vote-text/)
identified the operation. The simplified exchange implementation accepts the
range directly. This packet independently compiles both derived-ratio paths
and the second binary64 check. Its new comparison covers the entire caller.
The previously matched 190-byte helper contributes zero new bytes.

## Observations and placement

The incoming GOT slot is 0x64e6bd0. Entry traversal follows direct branches
and call fallthrough and covers all 245 bytes in 58 instructions exactly once.
The raw Rust object matches 214 bytes. All 213 bytes outside eight four-byte
fields agree. The verifier compares each signed displacement to S + A - P
with A = -4, using the GOT slot for S on GOTPCREL. All 245 bytes agree
without masking, modifying code or extracting placements from this caller.

* PLT32 +11 resolves the local fraction boundary through four reachable
  direct calls in rate-curve peer 0x4493270 to one 355-byte FDE.
* Six PC32 fields resolve by compiled constant bytes and independent divsd
  and movsd references in two other FDEs. Both values have duplicate copies
  in rodata. The peer addresses in offline.txt disambiguate them.
* GOTPCREL +190 names __udivti3. The pinned prior source replay freshly
  checks compiler-builtins 0.1.160 against all 17 prior bodies. The raw
  relocation-free helper hash selects one indexed FDE. Inverting .rela.dyn
  R_X86_64_RELATIVE entries in .got gives slot 0x64dfaf8. Swapping its
  addend with the caller slot's in a copy of the table retains both valid
  destinations and fails comparison at +190.
* The 24-byte CIE matches. The object FDE is 44 bytes versus 40 at
  0xe8a848. Length, CIE distance and initial PC differ. The target PC
  resolves to entry, and the object PC32 references .text.ltv. Range,
  augmentation and CFI agree through the target end, followed by four
  DW_CFA_nop bytes only in the object. No unwind coverage claimed.

## Interpretation and limits

With S = 10^14, a successful scaled zero clears. Positive n must be at
most S and n/S must reach 0.2. Below S/2 the next numerator is
floor(2Sn/(S+n)) via u128 division. At or above S/2 it is floor((S+n)/2).
Both paths compare that value divided by S to 0.2 and retain the original
n on success. Failure writes tag 2 and byte 4. Names, Rust types, input
reference layout and error meaning are inferred. The local fraction shim
only supplies a direct call boundary. Its six-byte forwarding body is
excluded. No parser equivalence, full object link or runtime claim.

The inventory has no compiler-builtins vendor or fork path. The pinned
rustc commit path, .comment and build-provenance facts agree with the
toolchain in offline.txt. Installed rust-src is sufficient for the helper.
Original Cargo graph, exact flags, possible private edits elsewhere and
weak symbol selection remain unknown. The prior pinned verifier supplies
the rust-src tree check, compilation flags, FDE reader and CFG traversal.
Upstream terms are recorded in RE-002-node115-compiler-runtime-source-cohort.
New Rust and Python are MIT.

## Evidence

From repository root with rustc +1.95.0, rust-src, GNU ar/nm, Python 3,
Capstone and pyelftools, run

```sh
p=research/work-items/RE-002-node115-dep-compiler-builtins-arithmetic-proof
mkdir -p work/cb
python3 -B "$p/verify.py" >work/cb/replay
cmp "$p/offline.txt" work/cb/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

verify.py compiles ltv.rs directly for x86_64-unknown-linux-gnu at opt-level
3 with overflow checks. The separate Rust test uses scaled integer inputs
and checks nine cases around parse failure, zero, minimum, half and maximum.
Only the newly built test runs. offline.txt records object hex, raw offsets,
ELF relocation types (2 PC32, 4 PLT32, 9 GOTPCREL), placements, frame bytes
and controls. MANIFEST.sha256 covers the four other files.
`make doctor` passed. `make verify` stopped at the pre-existing packet
digest mismatch for src/node115-agent-erase-state/nonce.rs. Repository-wide
tests and registration are deferred to integration.
