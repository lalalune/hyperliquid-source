# RE-010 #3924 · SpotDeploy with an optional string

Component `action-dispatch`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f73892393af63c4d2806f96af501c99263bc4ebb. Static analysis only.
Which checks precede the continuation in these three private calls from the
[SpotDeploy handlers](../RE-010-node115-action-dispatch-scope/scope.tsv)?

## Evidence

Addresses are ELF virtual addresses, ends exclusive. [census.json](census.json)
includes the target bytes, input and result instructions, bound references,
unwind records, disjoint FDEs and control build. The verifier decodes each
complete parent, guard and continuation and checks their FDEs.

| Copy | Parent | Call | Guard FDE | Continuation | Raw equal |
|---|---|---|---|---|---|
| Central | 0x2948700 | 0x2948c99 | 0x2c56db0..0x2c57083 | 0x2c51f20 | 683/723 |
| Recording | 0x5439240 | 0x5439842 | 0x55cb700..0x55cb9d3 | 0x55c1f80 | 692/723 |
| Timed | 0x5439d70 | 0x543a372 | 0x55cb9e0..0x55cbcb3 | 0x55c19f0 | 691/723 |

Each parent passes R12+8 in RCX, the word at R12+64 in R8 and either
null or R12+40 in R9. The result test compares the leading word to 0x1a2.
On success the parent writes byte 8 and forwards the qword at result +8.

1. At guard +0x1a a null R9 skips the length check. Otherwise the unsigned
   comparison at +0x23 accepts lengths below 101 at R9+16. Longer strings
   return tag 0x158 and the original R9 before any allocation.
2. The input name is copied by length, with pointer 1 for zero length.
   The call at +0xc8 checks the copy. Only tag 0x1a2 reaches the decimal
   comparisons. As in the [standalone guard](../RE-010-node115-spot-token-spec/README.md),
   the two bytes at +24 and +25 must be ordered and at most 10.
   Failure gives 0xee and the 41 bytes at 0x7bc5fe. A name error instead
   propagates its own tag and payload. Both release a nonempty clone.
3. The unsigned test at +0x240 rejects values at or above
   0x0ccccccccccccccc with tag 0x154 and the value, releasing the clone.
   Otherwise +0x274 calls the corresponding continuation with the owned
   specification, constants 100000 and 1, the value and optional slice.
   The original specification remains borrowed.

## Implementation and comparison

[spot.rs](spot.rs) is an independent Rust probe. Its state, key, error
variants and return types model only the observed layout and ABI. The
semantic names of the optional string and unsigned amount are unresolved.
The name check and the function behind the submit adapter are unresolved
Rust calls in the release build. The adapter preserves an out-of-line
direct call. Its body earns no credit. The extra validate_owned entry
exposes validation separately in the same object. Without it the same
text matched but the last FDE carried four more DW_CFA_nop bytes.

Two builds in fresh directories must agree on every byte of the selected
function, its raw relocation records and its unwind comparison input.
[bodies.bin](bodies.bin) stores one unplaced 723-byte compiler section.
Across the three separate extents, 2066/2169 bytes are raw equal, 2049/2049
outside fields. Zero functions are raw equal. No linker placement or branch
mask is applied. The ten four-byte RELA fields per body all use addend -4.
The replay checks the symbol patterns and allows compiler hash and LLVM
suffix differences for the literal and submit symbol across checkouts.
The original names are archived.

| Field offsets | Kind | Checked destination |
|---|---|---|
| 0x71 | GOTPCREL | 0x64df480 → 0x6355830, allocator |
| 0x8c | GOTPCREL | 0x64df508, GLOB_DAT memcpy |
| 0xca | GOTPCREL | 0x64e4e58 → 0x4308890, name check |
| 0xfa | PC32 | 0x7bc5fe and complete compiler literal |
| 0x19f, 0x29e, 0x2c7 | GOTPCREL | 0x64df4a0 → 0x635de30, sized release |
| 0x275 | PLT32 | per-copy continuation in table above |
| 0x2b1 | GOTPCREL | 0x64df498 → 0x141e264, allocation error |
| 0x2cf | PLT32 | 0x63f0a50 → 0x64ee178, JUMP_SLOT _Unwind_Resume |

CIE, CFA program including padding, personality and LSDA compare equal
after pointer resolution by unwind_compare_115. Of three call-site
intervals only [187,206) has a landing, at 693. It releases the nonempty
copy and resumes unwinding. No vtable field occurs. The verifier rejects
833 mutations per target, one bit in every guard byte, every byte of the
67-byte caller witness and literal, and one each in the CFA and LSDA.
Replacing label.as_deref().map with label.map leaves the same extent and
frame but changes offsets 38 and 39 from 65 72 to 64 76. Both accept 100
bytes and reject 101. Only the former matches the node.

## Reproduce

From the repository root on Linux x86-64 with the locked dependencies
cached. [offline.log](offline.log) records tool versions and results.
The census builds the existing ad_val_ref harness offline with four jobs
for its tikv-jemallocator rlib. It invokes rustc 1.95.0 with ThinLTO,
16 codegen units, optimization, overflow checks, saved objects and
unresolved symbols allowed at link time. See [census.py](census.py) for
the full commands. Pass --write only to regenerate the two archives.
The link products are never executed. Only the Rust test probe runs with
synthetic boundaries, including all 65536 decimal pairs, absent, empty
and multibyte strings, the amount cutoff, error precedence and unwinding.

```bash
set -eo pipefail
p=research/work-items/RE-010-node115-spot-deploy-optional
mkdir -p work/i30
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
rustc +1.95.0 --edition 2021 --test "$p/spot.rs" -o work/i30/spot-tests
work/i30/spot-tests
python3 -B -m unittest tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

## Results and limitations

These three windows leave identity open. Linked layout, original types,
compiler settings, the surrounding callers, external helpers, continuation
semantics and the component denominator remain outside the comparison.
Next compare the 1364-byte central continuation with both 1413-byte peers.
