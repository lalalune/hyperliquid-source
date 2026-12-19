# RE-009 #3923 ABCI checkpoint ust sequence

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 021e918033. Do the outer sequence bytes distinguish row
stride, key position and value position when code size stays constant?

## Evidence

ELF VAs throughout. 0x422ed40 calls 0x3c13960 at 0x422ee82.
The named path at 0x3c14770 loads ust at 0x7b9f36, passes length
three, calls 0x41c6110 and checks the result. At 0x3c1478e the
checkpoint writer passes r15+0x968 to the call at 0x3c1479d.
This selects the whole .text FDE **[0x4180ab0,0x4181255)**.

| Row observation | Instructions |
| --- | --- |
| Base pointer loaded from +8 | 0x4180ac7 |
| Step 96 | 0x4180bdd and 0x418102c increment r13 |
| Key at +72 | 0x4180bea, calls 0x41cf6c0 and 0x41ce910 |
| Value at +8 | 0x4180d39 and 0x4180ec2, calls 0x421f360 and 0x421f880 |

The [reader projection](../RE-008-fam-a-order-decoders/state/l/src/locus.rs)
has a 64-byte UstUserState. The borrowed value writer tests words
at offsets 0, 8, 16, 24, 32 and 40, a time candidate at 48 and
bytes at 60 through 62. At 0x421f3a5 the time default comparison
uses 0xf6401a. 0x421f478 references ln. Subsequent named branches
use R, C, P, t, no, f and r before two field helpers. [ust.rs](ust.rs)
uses these observations and the [abstraction probe](../RE-002-node115-serde-user-abstraction/)
for a tentative value type. The unused row word, precise container,
time representation, enum names and value semantics remain unresolved.

## Reproduce

The harness adapts the [nonce sequence](../RE-009-i3923-abci-nonce-set-sequence/)
and [token probe](../RE-009-i3923-abci-aqav2-token/) with the same
two additional key projections. Rust 1.95.0 on Linux x86-64,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. Cargo release,
opt-level 3, ThinLTO, 16 CGUs, overflow checks, four jobs and
-Csave-temps. serde 1.0.228, rmp 0.8.14 and rmp-serde 1.3.0.
In the scratch dependency copy, force inlining of compound conversion
and sequence element emission and outline newtype dispatch. The
fetch step is optional with cached dependencies. No linked driver
or node runs.

```sh
p=research/work-items/RE-009-i3923-abci-ust-sequence
objdump -d -Mintel --start-address=0x3c14769 --stop-address=0x3c147a2 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4180ab0 --stop-address=0x4181255 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x421f360 --stop-address=0x421f87a artifacts/node/115/hl-node
python3 -B "$p/rebuild.py" work/ust-a --fetch
python3 -B "$p/rebuild.py" work/ust-a
python3 -B "$p/rebuild.py" work/ust-b
python3 -B "$p/verify_ust.py" work/ust-a work/ust-b >work/ust.log
cmp "$p/offline.log" work/ust.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial capture adds --save to verify_ust.py. From the unregistered
base run `bash "$p/register.sh"` and `make catalogue`.

## Comparison and limits

Two builds reproduce the same STT_FUNC. [bodies.bin](bodies.bin)
matches 1,861 of 1,957 target bytes raw and 1,853 of 1,853 fixed
bytes. All 15 PLT32, ten GOTPCREL and one PC32 operands are four
bytes with addend -4. The verifier checks all destinations, the
placed CIE and FDE and 81 unchanged LSDA bytes. Overflow metadata
names the local encode.rs at 527:17 and the target copy at 525:17.
Two preceding inline attributes account for the line change. No
vtable operand was identified. The other fixed match 0x2253210 calls
0x25e7940 for the first array length and differs at both pairs of
element writers. No twin credit.

Adding a trailing word changes stride to 104 and breaks 42 fixed
bytes. Moving the unused first word after the value preserves stride
and key position but breaks 301 fixed bytes. Both controls retain
the same extent. Replay also checks one bit per fixed byte, every
operand and the two off-by-one boundaries.

Six of twelve direct Rust helpers match outside their relocations.
The two key writers, two integer writers and two value writers differ
in length. Value lengths are 1,223 versus 1,306 and 1,646 versus
1,810. See [offline.log](offline.log) and [census.json](census.json)
for raw comparisons, controls, frames and target addresses. No helper
credit. Final placement, deeper calls and component identity remain open.
