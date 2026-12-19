# RE-009 #3923 ABCI checkpoint address_to_nonce_set

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d99a5fc8e4. Can the sequence writer be separated from the other
same-size writer using the checkpoint caller and newtype data?

## Observations

All addresses are ELF VAs. 0x422ed40 calls 0x3c13960 at 0x422ee82.
The latter loads address_to_nonce_set (20 bytes at 0x7bad37) at
0x3c14b41, calls 0x41c6110 at 0x3c14b50 on the named path, and passes
r15+0x20a8 at 0x3c14b5f to the call at 0x3c14b6e. This selects the
whole .text FDE **[0x413dae0,0x413e293)**.

The caller of the element writers advances the row pointer by 64
at 0x413dc0d and 0x413e06c. It projects +40 at 0x413dc1a.
0x413dcb0 calls 0x41d0a90, which at 0x41d0b7b specifies 42 output
bytes, 20 input bytes and calls through 0x64e4d08. The buffered
path uses 0x41d38e0. The two value sites at 0x413dd7b and 0x413df14
call 0x41a4c70 and 0x41a3a60. Both reference the eight bytes NonceSet
at 0x459ca0. The former passes the row base in r8 at 0x413dd78.

## Model and reproduction

[nonce.rs](nonce.rs) adapts the MIT [paid sequence](../RE-009-i3923-abci-priority-paid-sequence/)
iterator and explicit tuple creation. The [reader model](../RE-001-node115-fam-a-type-drop-glue/harness/l/src/trackers.rs)
suggests a BTreeSet. The probe uses u64 and the [token writer](../RE-009-i3923-abci-aqav2-token/)
hex adapter. Two additional projections encourage sharing of key
serialization. Unread words model offsets only. The backing container,
key domain, nonce representation and unused fields remain hypotheses.

Linux x86-64, rustc 1.95.0, Python 3.12, Capstone 5.0.7, pyelftools
0.33. Release opt-level 3, overflow checks, ThinLTO, 16 CGUs, four
jobs and -Csave-temps. The token lock uses serde 1.0.228 and rmp
0.8.14. The local rmp-serde 1.3.0 copy changes only inlining hints.
It requests inline conversion and sequence element emission, and
outlines serialize_newtype_struct. No driver or captured program runs.
The fetch step is optional for a warm cache.

```sh
p=research/work-items/RE-009-i3923-abci-nonce-set-sequence
objdump -Mintel -d --start-address=0x3c14b3a --stop-address=0x3c14b73 artifacts/node/115/hl-node
objdump -Mintel -d --start-address=0x413dae0 --stop-address=0x413e293 artifacts/node/115/hl-node
python3 -B "$p/rebuild.py" work/nonce-a --fetch
python3 -B "$p/rebuild.py" work/nonce-a
python3 -B "$p/rebuild.py" work/nonce-b
python3 -B "$p/verify_nonce.py" work/nonce-a work/nonce-b >work/nonce.log
cmp "$p/offline.log" work/nonce.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial capture adds --save to the verifier. From the unregistered
base use `bash "$p/register.sh"` then `make catalogue`. The verifier
uses the literal reader from the accompanying checkpoint-context packet.

## Comparison and limits

[bodies.bin](bodies.bin) contains the complete compiler STT_FUNC.
Both builds match each other. 1,868 of 1,971 bytes match the target
raw. All 1,859 fixed bytes match outside 15 PLT32, 10 GOTPCREL
and three PC32 operands, each four bytes with addend -4. The check
covers all 28 destinations, the placed 32-byte CIE and 84-byte FDE,
and 81 unmodified LSDA bytes. The overflow Location moves from
525:17 in the node to 527:17 with two preceding inline attributes.
Source paths differ. No vtable operand was identified.

The other fixed match 0x21f7ff0 calls 0x25e7940 for the first array
length and differs at both key and value pairs. It gets no credit.
The 72-byte stride control produces 1,973 bytes. Renaming the
newtype NonceMap passes the fixed comparison but fails the literal
check. The replay tests each fixed byte, every operand and both
off-by-one boundaries.

Six of twelve direct Rust helper bodies match outside their slots.
Both key, unsigned integer and newtype writer pairs differ in size.
[offline.log](offline.log) lists all extents. [census.json](census.json)
retains target bytes, compiler slots, helper comparisons, unwind records
and controls. No helper credit. Transitive calls, exact data placement,
runtime dependencies and full component identity remain open.
