# RE-008 · #3928 · MessagePack writers for stakes, delegations and validator state

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Staking slice C. The first comparison started on `c431aa8c42`. The
second extends it on `cbf431b1ed`. The map comparisons extend the same packet
on `5314014a39`. The sixth window extends the packet on `17588b0da0`. The three owned-buffer comparisons extend `fc147db92b`. The original nine windows were previously unregistered.

| Value | ELF VA, exclusive end | Bytes | Raw equal | Non-relocation equal |
| --- | --- | ---: | ---: | ---: |
| Stake | 0x4226090..0x42261a4 | 276 | 244 | 244/244 |
| UserDelegation | 0x4223340..0x422348c | 332 | 296 | 296/296 |
| Delegations | 0x4223490..0x4223727 | 663 | 631 | 631/631 |
| ValidatorState | 0x4223a00..0x4223c07 | 519 | 487 | 487/487 |
| L1VoteStakes | 0x42242b0..0x42244c7 | 535 | 503 | 503/503 |
| CValidatorStakes | 0x42261b0..0x42264d0 | 800 | 750 | 748/748 |
| Stake, owned buffer | 0x4225ec0..0x422608e | 462 | 439 | 434/434 |
| CValidatorStakes, owned buffer | 0x42264d0..0x4226877 | 935 | 891 | 883/883 |
| L1VoteStakes, owned buffer | 0x42244d0..0x42247d1 | 769 | 744 | 737/737 |
| EpochDelegation | 0x42227f0..0x4222949 | 345 | 301 | 301/301 |
| EpochDelegation, owned buffer | 0x4222c00..0x4222e71 | 625 | 592 | 585/585 |
| UserDelegation, owned buffer | 0x4222e80..0x422307b | 507 | 480 | 475/475 |
| ValidatorState, owned buffer | 0x4223c10..0x4223ee1 | 721 | 690 | 685/685 |

## Observations

In the enclosing serializer the LEA at 0x42262b1 supplies the 18-byte
`validator_to_stake` key. The call at 0x42263a3 enters the map traversal
at 0x4169680. Its call at 0x4169a38 passes the value in RSI and the
writer in RDX to this FDE. The mode byte at writer +11 selects a count
of two via map (0x3d4f6d0) or array (0x3d50270). Each key is conditional
on mode 1. The calls to 0x41c6110 take one byte each, `e` at 0x7c8770
then `t` at 0x7c842e. The unsigned writes to 0x3d517e0 take the words
at value offsets 0 and 8. Tag 2 permits continuation. The success
store is 0x8000000000000004. A failed write propagates the payload
with tag 0x8000000000000000 and skips subsequent writes.

The field names effective and target are inferred from the
[Stake decoder aliases](../RE-008-alt-global-votes/harness/l/src/lib.rs).
The [ABCI export](../RE-009-abci-state-export-115/) and
[unsigned writer](../RE-015-rmp-write-uint-b-115/) packets support the
writer roles. The probe models legal boolean modes and a borrowed Vec.
The three bytes after its pointer are opaque. An initial direct derive
produced a 199-byte wrapper with separate field logic. The reconstruction
uses separate Rust codegen units for the four working rmp helpers.

### UserDelegation

The parent LEA at 0x422350c selects `user_to_delegations` (0x7c94f1,
19 bytes). The call chain goes from 0x42235e8 to 0x4146330, from
0x4146a8b to 0x4178060 and from 0x4178418 to 0x4223340. This ties
the value writer to the nested map independently of adjacency.

In named mode this writer shares the `t` literal at 0x7c842e with Stake.
Here the first value is at +8. The call at 0x42233ee passes its address
and the four bytes `Time` (0x459f78) to the [newtype serializer](../RE-010-node115-agent-serialize-borrowed-identity/)
at 0x41a0380. The comparison at 0x42233f8 checks for 0x8000000000000004
before the `w` key (0x7c94f0) and the unsigned word at +0. The inferred
record replaces three opaque words in the prior decoder model for this
comparison only. The name wei is inferred. The three u32s are a layout
stand-in for the time payload. This function takes its address and
does not inspect those fields. The release probe leaves that serializer
as a Rust call boundary. The test substitutes a nil sentinel to check
order and argument forwarding. It makes no claim about Time bytes.

### Delegation and voting maps

The Delegations writer constructs two iterator descriptors. It tests
the high-bit niche of the first word for each map. In compact mode
it splits a wrapped ring into two slices. The 56-byte stride at
0x4223591 fits a 20-byte key with padding and a 32-byte nested map.
The second map starts at +32 and uses a 64-byte stride at 0x4223696.
The `validator_to_state` call at 0x42236ed enters 0x4166910, whose
call at 0x4166c82 writes one ValidatorState via 0x4223a00.
This connects both sides of the outer record to compared value writers.

ValidatorState emits `total_delegated` from +32 before
`delegator_to_epoch_delegation` at +0. The latter builds a 48-byte
row iterator and passes it to 0x4186480. The three-word value
represents the [epoch delegation layout](../RE-008-alt-global-votes/harness/l/src/lib.rs).
The ring stride constrains its size but does not identify its contents.
The initial probe passed an iterator enum directly and produced 693,
538 and 555 bytes. Wrapping that enum in the single-field Rows type
reproduces the common stores of the ring and tree paths.

The [L1VoteStakes decoder](../RE-008-alt-vote-trackers/) identifies
`vas` and `qsf` under ActionTracker's `sta`. The caller loads `sta`
at 0x3690a54, advances by 72 and calls 0x42242b0 at 0x3690a7d.
The value writer uses 32-byte rows for `vas` (0x4142870) and passes
the f64 at +32 to 0x4199450, which writes marker 0xcb at 0x419947a.
Staking attribution follows the existing L1VoteStakes writer at
0x42247e0 and remains provisional for shared voting code.

The four collection writers are external Rust call boundaries.
The test configurations report iterator lengths instead of encoding
nested values. They check tree and ring dispatch, row strides, ordering
and the named vote factor. No nested map or Time bytes are credited.

### CValidatorStakes

The call at 0x420b6d0 identified by the [staking ownership analysis](../RE-008-node115-whole-staking-proof/)
reaches the parent of Stake. At 0x4226247 the tag at +0 selects the
unsigned value at +8 or nil (0xc0). The names at 0x4533d0, 0x7c951c and
0x7c952e confirm the order `max_n_validators`, `validator_to_stake`, `hv`.
The map starts at +16 and uses 40-byte rows. The last call forwards
the field at +48 to 0x41730d0. Its BTreeSet type and Option<usize>
for the first field follow [the decoder](../RE-008-alt-vote-trackers/).
Only the reference to the set is visible here. Tests trace both collection
lengths, with absent, zero and 128 limits in both modes.

The nil path makes two capacity checks. With a plain Vec write the probe
produced 669 bytes. An explicit try_reserve followed by extend_from_slice
gave 800 bytes but tested the grow result as a dword, differing at
+0x2c7, +0x2cb and +0x2cc. Using a fallible io::Write adapter as in
[the codec harness](../RE-005-node115-wave20-rmp-serde-b-census/harness/lib_rmpb/src/lib.rs)
reproduces the byte test and the error return at 0x422647e. The first
key tests mode against zero, subsequent keys against one. This models
valid booleans. The grow and reserve calls agree with [the RawVec
bindings](../RE-002-node115-indexmap-unique-link/). No claim about
allocation failure elsewhere in the writer.

### Owned buffers

The call at 0x4172a4b enters the second CValidatorStakes serializer.
It writes the header directly into a Vec with length at +16 and reads
the mode at +27. It calls 0x4139180 at 0x42266c0. Both calls at
0x41392fb and 0x4139395 reach 0x41c0750, which calls the second Stake
writer at 0x41c0888. The two unsigned writes use
[0x3d51450](../RE-015-rmp-btreeset-u32-115/) and all five capacity
checks lead to 0x43bd910. The initial isolated rmp header and key
probe produced 444 bytes against 462, with different capacity reloads.
Moving the key operation into the owned_wire module gave an exact
non-relocation comparison. Neither candidate forces a load or a register.

At 0x4226540 and 0x42265e0 the two movups instructions fetch 16 bytes.
The latter key ends with the immediate 0x656b at 0x42265eb. The verifier
checks the entire referenced 18-byte object as well as the instruction.
Changing the first byte leaves the code identical and fails the literal
check. Changing the final byte fails the instruction check. The `hv`,
`e`, `t`, `vas` and `qsf` keys are immediate bytes in these variants.

The parallel ActionTracker caller at 0x3690753 reaches 0x42244d0.
The map call goes to 0x41356a0. The writer emits 0xcb followed by
big-endian f64 bits. Passing the factor by reference in the field closure
produced a same-size probe with 98 non-relocation differences. Passing
the value matches. The voting attribution remains provisional as above.
The nested collections are call boundaries here too. The tests compare
the two writer forms with the same collection traces and check the
Stake output for initial capacities from zero through the output size.

### EpochDelegation

The borrowed ValidatorState call at 0x4223bc9 enters 0x4186480.
Within that FDE, the call at 0x4186838 writes a single value at
0x42227f0. Another path at 0x41866ce calls 0x41bd8b0, which passes
the value to 0x4222c00 at 0x41bd9e8. This connects both writers to
the same delegator map. Neither value FDE had a window on 28fec5fc4f.

The borrowed writer passes unsigned words from +0, +8 and +16 at
0x4222893, 0x42228d4 and 0x4222911. The preceding one-byte keys
are `c` (0x7c8a32), `m` (0x7c8a30) and `e` (0x7c8770). The owned
writer encodes the keys as immediates and calls 0x3d51450 three times.
The [decoder aliases](../RE-008-alt-global-votes/harness/l/src/lib.rs)
suggest current, lazy_min and lazy_epoch_round. This narrows the
three-word layout inferred from the 48-byte stride. It does not
establish how those values change at an epoch boundary.

The first three-field probes matched. In the borrowed probe,
changing `m` to `n` leaves identical code but fails the literal check.
In the owned probe, changing `c` to `d` changes the instructions.
Both writers are tested in named and positional modes with distinct
unsigned encodings for 127, 128 and u64::MAX.

### Owned UserDelegation and ValidatorState

At 0x41782ae the user delegation map traversal calls 0x41c0090.
The call at 0x41c01c8 enters 0x4222e80. This writer passes the field
at +8 with the name `Time` to 0x419a5c0, tests the result and passes
the word at +0 to 0x3d51450. The `t` and `w` keys are immediate bytes.
The test requires the same arguments and nil sentinel as the borrowed
Time trace. The real Time serializer remains outside this comparison.

The call at 0x4166e0b in the validator map traversal reaches
0x4223c10. It reads the total at +32 and writes `total_delegated`
using two overlapping immediate stores. Two movups loads at 0x4223cf7
and 0x4223d03 copy the second key. They read 0x7c94e0 and 0x7c94d3,
respectively. The object relocations have addends +9 and -4. Solving
S = P + disp32 - A for each gives one base at 0x7c94d3. The verifier
checks the entire 29-byte object and rejects a changed addend or
a changed last character even if the body is unchanged.

At 0x4223df4 this writer calls 0x41487d0. Its calls at 0x414894b
and 0x41489e5 reach the same pair writer at 0x41bd8b0 that leads to
owned EpochDelegation. The tests trace one tree and one ring entry
in both modes. The first owned probes matched. These two functions
were absent from the registry on 28fec5fc4f.

## Evidence

- Change types: non-ui
- Test results: From repository root run the commands below. Rust tests check both wire forms, delegation field order and Stake widths at 0, 127, 128, 256 and u64::MAX. Only the reconstruction runs.
- Proof of change: [records.json](records.json) retains the raw comparison. 7,048/7,489 bytes raw equal, 7,009/7,009 equal outside 98 PLT32 and 22 PC32 fields. [body.bin](body.bin) contains the original unlinked compiler output. Only four-byte RELA fields with addend -4 or the one +9 addend documented above are excluded. The verifier checks the 35 distinct symbol bindings across thirteen FDEs, callee FDE starts, all literal bytes and no additional relocations. There are no jump tables.
- Runtime logs: [offline.log](offline.log) includes two-build verification, arity variants, fourteen equal-code literal substitutions, seven embedded key mutations, a changed interior addend, opcode flips, swapped callees and all 120 destination controls.

```sh
p=research/work-items/RE-008-i3928-stake-writers-115
python3 "$p/verify.py" --rebuild
cargo +1.95.0 --config 'source.crates-io.replace-with="vendored"' --config 'source.vendored.directory="src/node-runtime/vendor"' test --offline --locked --manifest-path "$p/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Rust 1.95.0, opt-level 3, 16 codegen units, checked overflow, Cargo.lock
with repository vendor sources, Python 3.12, pyelftools 0.33, GNU ar and
objdump 2.42 (`-d -Mintel`). No callee body, unwind equality, original
build graph or whole-component credit. Staking identity remains open.
The intermediate pair serializer at 0x41c0750 already has a serde_core window. The next open question is the remaining staking ownership and call closure.
