# RE-002 #3929 · alloy-sol-types tuple word count on node #115

Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static offline analysis only. The coordinator candidate is the full FDE
`[0x37be710,0x37be78e)` (126 bytes, FDE 0xe07b94). A search of
research/catalogue/byte-coverage.json windows found no overlap during analysis.
No registry or gate changes.

## Evidence

Change types: non-ui

Test results: From the repository root on Boat Linux AMD64 run

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-alloy-sol-types-proof
bash "$p/build.sh"
python3 "$p/verify.py" > work/sol-replay.log
diff -u "$p/offline.log" work/sol-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) records the static replay, tool versions,
input and body hashes, branches, caller instructions, relocations and controls.
The verifier checks real .eh_frame records at the indexed VAs and decodes
the full extents linearly. The CFG checks cover the count function and selected
edges in its caller. No captured code ran.

Proof of change: The vendor inventory and build provenance correctly report
four unversioned paths, first at file offset 0x435b77. Following relative
relocations into these strings gives seven location records. Two differentiate
the checked sources. The tuple macro invocation and total_words addition
are at token.rs 702:1 and 90:9 in the target and the compiled 1.6.1 copy.
The corresponding lines are 761 and 93 in the local 1.7.3 copy under
src/node115-l1-block-number-precompile/vendor. This independently supports
the earlier RE-011 batch 6 preference for 1.6.1 based on error tags. The
vendor census Panic::kind example shared across versions cannot resolve
this distinction. Unmodified 1.7.3 with ordinary source coordinates fails
this check. Earlier releases, including 1.6.0, and private edits remain possible.

## Rebuild and comparison

The MIT probe instantiates Token::tail_words from the batch 6 harness's
vendored alloy-sol-types 1.6.1 (MIT OR Apache-2.0). The verifier checks its
files against that packet's manifest. The upstream origin relies on that
packet's attribution. No independent archive authentication was performed.
Cargo uses that workspace's locked path dependencies, including primitives
1.7.3 and sol-macro 1.8.1, with default features disabled for sol-types.
See build.sh for the exact offline release and rustc 1.95.0 commands.
Overflow checks are on and LTO is disabled for this experiment. These are
reproduction inputs. The node's exact graph, compiler options and potential
local fork remain unknown.

[rebuilt.hex](rebuilt.hex) is the unlinked probe::count section, verified
against the fresh object. Exactly 102/126 bytes compare outside six disp32
operands. Mask starts in decimal are 90, 96, 103, 109, 116 and 122.
The three PC32 references resolve through object data relocations to the
same source suffixes and line/column pairs as the ELF locations. Absolute
path prefixes differ. All three GOTPCREL references name the addition
overflow routine and reach slot 0x64df520 in #115. Its relative relocation
points to 0x1681da0 with the expected addition message. The caller also
uses the multiply helper at 0x1681dc0. Both pass messages to 0x1680e80.
Neither helper nor the downstream panic implementation is rebuilt here.
No linked displacement bytes are credited.

## Caller and interpretation

The observed hot path rounds RSI up to words with (RSI + 31) >> 5 and
returns RDI + ceil(RSI / 32) + 10 for valid lengths. Nine conditional
branches reach three cold blocks. The initial unsigned threshold guards
rounding, the RDI addition tests for zero, and the remaining checks guard
tuple accumulation. The probe models packed bytes, a dynamic sequence of
single words, then six static words. Each dynamic field contributes two
words of overhead. Reversing the dynamic fields produces 130 bytes and
changes the first guard. A one-bit change to the first branch displacement
in a copy of the target fails comparison at +6 even after masking.

In caller FDE 0x38e93e0..0x38ea5b4 the calls at 0x38e9bb0 and 0x38e9cca
share RSI from [rsp+0x90] and take RDI from R12 and RBP respectively.
The first result feeds checked size arithmetic with a token.rs 90 edge.
The second feeds a guarded left shift by five and checked addition to
the last offset, with distinct encoder.rs 104:22 and 104:13 edges.
This agrees with Encoder::bump_offset arithmetic. The specific Solidity
types, business operation, original tuple declaration, equality of the two
RDI values and full caller behavior remain unresolved. No caller bytes
are proposed for registration.
