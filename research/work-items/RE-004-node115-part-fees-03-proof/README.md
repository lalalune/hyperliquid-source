# RE-004 #3913 · fees · ordering before and after the width-two scan

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `f9da05f51bbdb6ffc24375b003743eac78660f8a` plus the source hashes in
proof.log. Independent MIT Rust and static offline analysis only.

The seed catalogue is empty. On this base byte-coverage.json registers
0x36e1b10..0x36e1b81 via the first-party census and has no code window
overlapping 0x36a1c20..0x36a31ff. RE-004-node115-fee-window-order identifies
the helper's fees.rs:259:57 diagnostic and RE-004-node115-fee-validator-route-115
records the enclosing validator's caller. Here the new question is which
adjacent and pair orders reach its next guard.

## Observed

The verifier checks the two indexed .eh_frame PC-relative starts and sizes,
decodes both extents contiguously and prints the caller slice in linked VAs.
From 0x36a2674 the six pointer/count slots at rsp+90,a8,c0,d8,20,38
(hex offsets, count at +8) feed forward walks with 8-byte steps. Each
UCOMISD compares next against previous. JBE loops on less, equal or
unordered. The guards use unsigned count below two or at most one.
All six rise exits jump to 0x36a2ad6.

At 0x36a27db the rsp+68 series uses integer CMP previous,next and JB
to continue. At 0x36a27fa r14/rbx supplies the floating series with
UCOMISD previous,next and JB. Equal fails both. Unordered sets CF and
continues in the floating loop. The rsp+50 descriptor is copied to
rsp+140 with width 2 at +150. CALL 0x36a283a targets 0x36e1b10.
AL nonzero branches to the same rejection block. Otherwise the pair
walk takes rbp+38/40, scales count by 16 and initializes both previous
values to zero. JBE at 0x36a2873 rejects the first coordinate and JA
at 0x36a2892 requires a strict rise in the second. Either unordered
coordinate fails. Exhaustion including zero rows reaches 0x36a2a0d.

## Implementation and comparison

ordering.rs takes already prepared slices. Names volumes, levels and
rates are inferred roles. True means continuation only. Inputs assume
valid stable slices, masked FP exceptions, DAZ clear and no signaling
NaNs. Reachability of special values, construction, later range checks,
fee application, original ABI, unwind equivalence and gates stay open.
The standalone unit is included by tests/ordering.rs. The existing
dependency-free library and input-only driver stay unchanged because
RE-004-fee-window-scan-115 pins them. Existing sealed and adversarial
tests exercise scan. Three new tests check each late rise, threshold
and coordinate boundaries and compare seven descending paths against
scan(width=2) for 49 ordered input combinations each.

Candidate raw windows for coordinator review, each 24 bytes through
the conditional backedge, paired with ordered section offsets in order:

    0x36a2690  0x36a26d0  0x36a2710  0x36a2750  0x36a2780
    +0x10      +0x40      +0x70      +0xa0      +0xd0

120/120 exact. Extending each by its full JMP gives 135/145 raw.
Offsets 25 and 26 differ in every rel32. Both sets converge on their
own rejection destination (Rust +0x191 clears EAX). No masking or
placement. These short repeated sequences do not identify source
ownership independently. The sixth scan and floating threshold compile
as try_fold calls here and pair code differs. No byte credit there.
The final increases helper matches 105/113 raw. Its PC32 Location and
GOTPCREL panic_bounds_check fields differ in all eight bytes. The
caller uses PLT32 relocations. proof.log includes complete emitted
ordered and three helper text sections with their RELA records.
No linked placement, data identity or additional helper registration.
Changing the final call RELA addend to -3 in a private object copy
must fail the relocation check before loop comparison.

## Replay from root

Use Python 3.11+ with Capstone 5.0.7, pyelftools 0.32 and Linux AMD64
rustc +1.95.0 (LLVM 22.1.2). The verifier runs rustc +1.95.0 --edition
2021 -O --crate-type lib --emit=obj on ordering.rs under work/fees03.

```sh
set -e
p=research/work-items/RE-004-node115-part-fees-03-proof
s=src/node115-fee-window-scan
w=work/fees03
mkdir -p "$w"
python3 "$p/verify.py" >"$w/replay"
cmp "$p/proof.log" "$w/replay"
CARGO_TARGET_DIR=$PWD/work/fees03/target cargo +1.95.0 test --manifest-path "$s/Cargo.toml" --locked --offline --release -j2 -- --test-threads=1 >"$w/tests" 2>&1
grep '^test ' "$w/tests" | sed 's/; finished.*//' | cmp - "$p/tests.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

make doctor passed. make verify authenticated the artifacts and imports,
then failed on an unrelated tracked packet digest for
src/node115-agent-erase-state/nonce.rs (unchanged here). Integration
owns full suite, catalogue and PR checks. No captured code executed.
