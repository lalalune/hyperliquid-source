# RE-010 #3919 | Outcome side-name validation

Exchange, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 82968c66102bb1b78ce85e04430ba9075bf807e4. Two complete callees of
[the outcome record converter](../RE-010-node115-outcome-handlers/README.md).
Independent MIT Rust object probe. No gate requested.

## Evidence

All addresses are ELF VAs. A .text scan for E8/E9 rel32 candidates finds
calls at 0x2c59d0d (in 0x2c59960) and 0x294dfad (in 0x294df30) to
[0x2c5ecb0,0x2c5f36f). Inside this converter, 0x2c5f07a and 0x2c5f0c1
are the only direct candidates for the two functions below. The checker
pins the containing FDEs and the bytes around both calls in census.json.
Indirect references remain possible.

At 0x2c5f029..0x2c5f07a the input pointers are record +0x60 and +0x78.
The comparisons of lengths at +0x70 and +0x88 against 101 select tag
0x158 for lengths >=101, 0x1a2 otherwise. Thus 100 passes and 101 fails,
in bytes. Both results are prepared before the first call. On return
only 0x1a2 reaches the second call with RDX=2 and an expected pair at
entry +0 and +0x20.

| First tag | Second tag | Observed output from 0x22f8ff0 |
|---|---|---|
| 0x1a2 | 0x1a2 | tag 0x1a2, pointers from +8 and +0x78 in order |
| other | 0x1a2 | copy first 112 bytes |
| 0x1a2 | other | copy second 112 bytes |
| other | other | copy first 112 bytes, call 0x2308120 on second stack copy |

The second tag is loaded at 0x22f909b. The first failure path starts at
0x22f90d3 and the second-only failure path at 0x22f912d. The cleanup
call at 0x22f911c follows the tag check at 0x22f910c.
For the double-length failure the second tag is 0x158. The cleanup
entry takes the signed greater-than branch at 0x230812c and falls
through 0x2308161. Subtracting 0xf0 leaves 0x68, above 0x19.
The unsigned branch at 0x230816b therefore goes straight to the
epilogue at 0x2308274. There is no release of the borrowed second
name. The checker pins the three blocks and the caller's tag selects.

At 0x2e2fb3d zero count returns true without inspecting the arrays.
Otherwise 0x2e2fb60 loads one pointer from each array, checks lengths
at +16, then calls bcmp on buffers at +8 with that length, including
zero. A length mismatch or nonzero bcmp returns false immediately.
The converter branches to 0x2c5f191 on false.

## Implementation and comparison

Inferred roles are two Result values combined with first-error priority
and equality of equal-count slices of String references. The four explicit
match arms in probe.rs preserve both failures until the match. The
exchange allocation for combine follows the caller and the specific
two-result policy. Its original module and genericity remain unknown.
The slice comparison is attributed to rust-core. Error is a layout model.
The opaque release call stands in for cleanup and makes no claim about
the complete destructor [0x2308120,0x23082ff) or the other tag payloads.

| Complete FDE | Raw | Outside RELA | Field | Destination | Placed FDE |
|---|---:|---:|---|---|---:|
| [0x22f8ff0,0x22f9170) | 382/384 | 380/380 | +301 PLT32 | 0x2308120 | 56/56 |
| [0x2e2fb30,0x2e2fb9d) | 105/109 | 105/105 | +33 GOTPCREL | 0x64df9f8 | 72/72 |

Both STT_FUNC bodies agree across two builds. Zero raw-equal and two
relocation-qualified. The only masks are the four-byte fields above
with addend -4. Placing destination minus field VA minus four gives
493/493 bytes. The first placement binds the local Drop section to
the observed cleanup entry. The second resolves to a GLOB_DAT for
bcmp. There are no other data or vtable operands in these bodies.
The shared 24-byte zR CIE matches directly. Placing the backward CIE
distance and initial PC gives the full FDEs with no LSDA. When built
without the length-only control the final object FDE had four additional
padding bytes. The comparison retains all bytes of the stated build.

The checker rejects all 3,944 one-bit flips including the operands,
wrong symbols and one-byte extension/truncation. Giving the last error
priority produces 423 bytes. Comparing only lengths produces 53 bytes.
Across all equal-size FDEs the respective masked twins are 0x50ece90
(drop at 0x50f0280) and 0x4fb35f0 (same bcmp slot). Neither is registered
here. Neither matches the placed bytes at the selected site.
census.json contains raw target bytes, hashes, controls, placements and
unwind records. bodies.bin holds the unlinked object bodies in table order.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc 1.95.0
(59807616e, LLVM 22.1.2). From repository root. No Cargo dependencies,
linking or execution. The checker runs the following compiler command
in separate temporary directories under work/ with a copy of probe.rs.

```sh
rustc +1.95.0 --crate-type=cdylib --edition=2024 -Copt-level=3 -Coverflow-checks=yes --emit=obj probe.rs -o probe.o
```

```sh
p=research/work-items/RE-010-i3919-exchange-side-names
python3 "$p/census.py" >work/side-names.log
cmp "$p/offline.log" work/side-names.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2c5f029 --stop-address=0x2c5f0ce artifacts/node/115/hl-node
python3 tools/byte_window_overlaps.py
python3 -m pytest -q tests/test_exchange_three_bodies_115.py
make verify catalogue-check
```

Use --save only to reproduce the stored comparison files. The conversion
body, destructor semantics, linked runtime implementation of bcmp and
component identity remain open. Next isolate the two lookup paths in
0x2c5ecb0 before the side-name checks.
