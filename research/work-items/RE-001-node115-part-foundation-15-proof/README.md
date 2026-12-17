# RE-001 #3906 expanded replay clock and bucket on #115

Foundation part 15. Linux x86-64 artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The offline run used 6cf2b2153981f34de32287dd889f42f70ecd5729 plus the submitted changes.
The new expanded test alone on 0c37eee98081b1c3fe9656bb2b119c95d334ada4
failed to import the absent API (base.log, same cargo command with --test expanded).
The checkout can fast-forward between commands.

## Scope and observations

The crate's lib.rs uses node115-date-time-display for rendering and canonical
reading and projects compact fixture words. ingress.rs uses node115-time-producer
for CE dates and decoded staging. These two local path dependencies are the
whole lock graph beyond the crate. replay.rs previously handled just rotation.
The [rotation](../RE-017-node115-replay-clock-rotation/README.md) and
[begin stores](../RE-017-node115-begin-replay-stores/README.md) packets cover
the lead-in. This Rust adapter joins those stages to the expanded guard,
input mirror and two quotient paths. It takes the established 0x4e38 layout.

disassembly.txt gives ELF VAs, unmasked bytes and Capstone decoding. verify.py
reads actual .eh_frame records and checks the caller 0x5a06600..0x5a07eb6
and callee 0x5483f50..0x5484663 against the index extents. It checks the
selected instructions and edges, including the direct call at 0x5a067ad.
RDX points at caller stack +0x218. R9 preserves that input. R13 in the
callee holds [RSI]. The signed date and unsigned subday comparisons can
skip rotation to 0x5483fd3. Height saturates and the round copies precede
the branch to 0x54845ff (low bit set, matching new height, byte unequal to 3).

At 0x5484024 the normal lane stores the new height at +0x1310 and the
incoming 12 bytes at +0x1318. EAX still holds the input date. At 0x5484040
the subday loads also use R9. Thus a stale input of two seconds against
a retained minute can advance a lagging one-second bucket from 1 to 2.
Using the retained clock would incorrectly store 60.

The signed year shift, nine ordinal bits, 400-year adjustment and reciprocal
century arithmetic imply Gregorian days relative to CE day 719163.
Multiplication by 86400 and 1000, plus the shifted nanos product, gives
milliseconds floored at zero after adding the fraction. If either operand
has high bits set, 0x54840fd divides by RCX, otherwise 0x5484233 divides
by ECX. Both paths use +0x4d08 and compare against +0x4d10 unsigned.
Only a strictly greater quotient reaches the store at 0x548410c.
The old value survives in RCX for SETA at 0x548415e and JBE at 0x5484177.

## Evidence

Change types: non-ui

Test results: 18 Rust tests passed including three new tests. Run at repository root.

```sh
p=research/work-items/RE-001-node115-part-foundation-15-proof
uname -sm
rustc +1.95.0 -V
cargo +1.95.0 -V
python3 -B -u "$p/verify.py"
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-checkpoint-clock-text/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The verifier derives constants from the instructions and
compares a manual translation of the reciprocal arithmetic to the independently
built Rust crate using Euclidean division. 3,600 synthetic cases include raw
flags, leap-biased fractions, both division widths and quotient ties.
The verifier rejects a changed ModRM byte selecting R8 instead of R9.
Rust tests compare a whole sentinel image, check guard ordering and preserve
prior stores on a corrupt zero divisor. ZeroDivisor marks a stop before DIV,
without claiming native error handling.

Runtime logs: offline.log and base.log. No captured code executed.
Height, round, mirror and bucket are inferred roles. Assumes disjoint admitted
input and state. No claim about admission, guard destination effects, work after
the bucket decision, compact equivalence, full replay or roots. No compiler
identity or registerable byte window claimed. Seed list empty. The catalogue
already lists compact 0x5483850. Expanded 0x5483f50 remains a semantic
candidate only. No gates changed.
