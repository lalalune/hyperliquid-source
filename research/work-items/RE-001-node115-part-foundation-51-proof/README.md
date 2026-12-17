# RE-001 #3906 • foundation • node #115 packed-date caller

Reference checkout 2bb8bdba6d1246990e07a61d0723317890ad881e, Linux x86-64,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
What does the caller at linked ELF VA 0x433d930 do with the date pair?
The prior RE-014-packed-date-difference-115 relation and registered Chrono
399/411 comparison stop at the helper. No caller row was found for this FDE.
The new independent MIT Rust elapsed.rs projects its post-lookup behavior.
lib.rs supplies Words and difference, probe.rs remains the existing stdin
leaf checker. The earlier packet pins lib.rs by digest. An initial module export failed
make verify, so lib.rs was restored. The verifier builds elapsed.rs as a
separate rlib linked to the existing crate via --extern. Cargo alone does
not include the new unit. No third-party dependencies or Cargo graph changes.

## Observations

offline.log records the complete 87-instruction caller, raw bytes and CFG
extent [0x433d930,0x433da51). The verifier parses .eh_frame and follows
internal branch edges with calls treated as returning. Direct calls at
0x433d961 and 0x433d969 target 0x3cc83c0 and 0x3f15c10. From 0x433d96e,
R12 holds the latter result. A zero dword at +8 selects a 12-byte copy
from R13 into +8. Another copy to +0x14 is unconditional. RDI=R13 and
RSI=R12+8 at 0x433d99e. Its RIP slot 0x64e0fc0 has R_X86_64_RELATIVE
addend 0x162a290 (RELA file offset 0x139788). The verifier checks that
411-byte FDE against the prior packet's SHA-256.

At 0x433d9a4 negative RAX with positive EDX increments seconds and
subtracts a billion nanos. Signed conversions, division by [0x458d50],
addition and MAXSD against zero precede an infinity check [0x459010].
UCOMISD/JBE at 0x433da05 or 0x433da22 selects zero for less, equal or
unordered against [R12]. Only [R15].byte=1 and BPL=2 take the two
qword equality exits for [R15+8] in {125,135}. Otherwise the above-threshold
path returns AL = 2 minus (signed R14 < 10000000000001 AND BL bit zero).
Here “bit zero” means the least significant bit, set for odd values.

## Inference and limits

First/latest, threshold and selection names describe data flow. Assume
distinct ordinary storage, stable inputs and default floating-point behavior.
Negative normalized pairs always clamp to zero and finite integer fields
cannot reach infinity. Hence Rust skips the negative conversion and
infinity fallback. None projects the helper guard after both writes.
The harness encodes this as 255. No native return is asserted there.
Only AL is claimed. No inferred business purpose, original type layout,
lookup behavior, panic behavior, execution of captured code or caller
compiler identity. No masks, new byte credit or gate requested. Next trace
the result lifetime and initialization through 0x3f15c10.

## Evidence

Change types: non-ui

Test results: From repository root on Boat, use the following commands.
The verifier uses Capstone x86-64 detail, Python binary64 and rustc
1.95.0 edition 2021 at opt-level 0 and 3. Exact versions are in offline.log.

```sh
p=research/work-items/RE-001-node115-part-foundation-51-proof
c=src/node115-packed-date-difference
make doctor
make verify
cargo +1.95.0 test -j2 --locked --offline --manifest-path "$c/Cargo.toml"
cargo +1.95.0 clippy -j2 --locked --offline --manifest-path "$c/Cargo.toml" --all-targets -- -D warnings
cargo +1.95.0 fmt --manifest-path "$c/Cargo.toml" -- --check
rustfmt +1.95.0 --edition 2021 --check "$c/src/elapsed.rs" "$p/check.rs"
python3 "$p/verify.py" >work/replay51
diff -u "$p/offline.log" work/replay51
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The independent static model specializes the timestamp
subtraction to year zero and ordinary seconds, includes guard and sentinel
cases, models the signed fraction adjustment and follows decoded decision
branches from 0x433d9f9. It checks the two timestamp triples and return
on 24,576 rows per build, including repeated thresholds, adjacent floats,
NaN, signed extremes and high ID bits. Both builds matched. Changing
the first ID immediate to 124 in memory affected 672 rows. Both Rust
builds rejected the first corrupted expectation. This is a bounded
semantic comparison, with manually projected stores and arithmetic.
It does not exhaust arbitrary dates or independently reprove the leaf.

Runtime logs: offline.log contains disassembly, hashes, counts and control
output. Only the authored harness and Rust library run for the comparison.
