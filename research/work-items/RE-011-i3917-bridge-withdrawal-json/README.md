# RE-011 · #3917 · Bridge2 withdrawal and deposit vote JSON

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `555fb89135`. This comparison resolves one unregistered upper
[bracket lead](../RE-011-i3917-bridge-upper-residuals/README.md) at
ELF VA 0x44d5f70..0x44d6233. The deposit comparison added on base
`662eb72ee7` follows a separate tracker from the same parent. No gate change.

## Observations

The PrettyFormatter path from 0x44d27a0 through the 21-byte
`withdrawal_signatures` key reaches 0x3681d00. The calls at 0x36775f6
and 0x462367d converge on this 707-byte FDE. [records.json](records.json)
pins the ten call instructions along both paths and every relocation.

At 0x44d5fc4 the writer loads `destination`, length 11. It takes the
address at input +8, zeroes 42 bytes of scratch space, and calls
0x3ee7590 with 20 input bytes. That [hex writer](../RE-008-node115-consensus-number-fields/README.md)
keeps leading zeros. At 0x44d604b it loads `usd`, length 3, then passes
the original input pointer to 0x4648c20. The independent Rust derive
reproduces this order with a u64 at +0 and 20 bytes at +8. The type
names and 32-byte total size are probe choices. The two field offsets
and integer writer specialization constrain the layout.

## Deposit comparison

The call at 0x44d2844 follows `eth_id_to_deposit_votes` to 0x3684bd0.
The two branches from 0x3682540 reach 0x44d3d10..0x44d3fd3 via calls
at 0x3677206 and 0x461155d. [Deposit records](deposit-records.json)
pin all nine edges. This FDE loads `user` at 0x459fa4 and `usd` at
0x7d16c8. It calls the same four helpers as the withdrawal writer.
The [deposit object](deposit-vote.o.bin) matches 641/707 bytes raw
and 635/635 outside its 18 RELA fields.

The two derives compile in the same build and differ at just one
non-relocation byte, offset 95. The length is 4 for `user` and 11 for
`destination`. Each object has its own literal relocation at offset 87.
The verifier rejects exchanging the bodies. It also rejects exchanging
only the target key addresses while keeping both lengths correct.
The [MessagePack probe](../RE-001-i3917-bridge-vote-tracker-serializers/)
observed this distinction for the other format.

## Comparison

The probe uses repository Serde 1.0.229 and serde_json 1.0.152 with
raw_value and unbounded_depth. An unmodified derive build produced a
573-byte body with two out-of-line serialize_entry calls. To reproduce
the captured split, verify.py changes only the inline hint on
serialize_key to inline(never) in a temporary serde_json copy. The
line count stays unchanged. The source path prefix is remapped to
serde_json for comparison of the three ser.rs Locations. Neither the
compiler's original inlining decisions nor its exact dependency graph
are inferred from this experiment.

The [unlinked withdrawal body](vote.o.bin) agrees on 642/707 raw bytes. The only
masks are 18 four-byte RELA fields with addend -4. All 635 other bytes
agree. All operands remain blank in the compiler output. The verifier
resolves the source literals and Locations across object files and checks
the node's exact addresses and contents. It checks eight direct calls
against four registered dependency FDEs, three panic GOT entries against
rust-core FDEs and the memcpy import by dynamic symbol. No helper earns
first-party credit. The Rust hex implementation is a functional probe for
this 20-byte input. Its own machine code is outside the comparison.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Rust 1.95.0, Python 3.12, Capstone 5.0.7,
pyelftools 0.33. Two clean ThinLTO builds agree. Three Rust cases
cover both tracker keys, the zero vote, leading zeros, nested indentation
and u64::MAX.
All 138 bridge tests passed.

Proof of change: Each FDE has zero overlaps before registration and one exact
interval afterwards. For each writer, all 707 source mutations, 18 changed
destinations, 18 missing relocations and 18 changed addends fail. All 19
caller redirects fail.

Runtime logs: [Offline verification and tests](offline.log). Static target
analysis only. No captured program ran.

```sh
p=research/work-items/RE-011-i3917-bridge-withdrawal-json
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The component denominator and whole-program identity remain open.
The separate [vacancy study](../RE-005-node115-bridge-request-abi-layout/withdrawal-vacancy-budget/)
covers the filter at 0x43523d0. Its full compiled body and the intermediate
tracker writers on both JSON paths remain outside this comparison.
