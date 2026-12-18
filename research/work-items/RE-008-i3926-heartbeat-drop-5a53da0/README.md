# RE-008 #3926 — Heartbeat tracker cleanup at 0x5a53da0

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 49164dcff8. Can one Rust layout account for both the consensus
tracker's cleanup and the wrapped row slice it actually calls?

## Evidence

All addresses are ELF VAs. census.py parses .eh_frame for exclusive ends,
decodes the constructor with Capstone and follows the actual object symbol
for each direct call. In 0x5a71ee0..0x5a722ec the LEA at 0x5a7203c
addresses validator_latency_ema (0x93b1d7, 21 bytes). The LEA at 0x5a720fe
addresses the Location at 0x64b8d08. Its RELATIVE relocation selects
node/src/consensus/heartbeat_tracker.rs at 0x430c77, line 59 column 39.
The four initially empty representations at rsp+0x18, +0x38, +0x58, +0x78
have capacity/head/length zero and pointer 8. At 0x5a72132..0x5a7219d
they move to +0x108, +0x128, +0x148, +0x168 relative to rsp+0x100.
At 0x5a721b5 memcpy fills the first 176 bytes.
The following 88 bytes at +0xb0 and the 12 bytes at +0x188 also come from
stack temporaries. The call at 0x5a72221 uses slot 0x64e87c0 (0x5a71aa0).
The final memcpy takes 0x198 bytes. On the exception path 0x5a7229a
passes rsp+0x100 to the whole-object cleanup. Earlier failure paths
release individual temporaries in reverse order, including the writer
and three map helpers shared with the whole-object cleanup.

A second constraint comes from 0x5a71aa0..0x5a71d90. At 0x5a71ae0
the destination advances by 0x148. At 0x5a71b1a..0x5a71b30 an index
times five, then scaled by four, addresses a 16-byte load and a 4-byte
load from consecutive offsets +8 and +24. The call at 0x5a71bb3 passes
the field and a pointer to the 20-byte copy to 0x4dda030. This supports
a 20-byte key for the third map independently of the drop comparison.

At 0x5a53db8 NEG/JNO distinguishes the high-bit sentinel from deque
storage. The first flat arm splits the wrapped range and calls 0x57d7420
at 0x5a53e1b and 0x5a53e26, with another call at 0x5a5406c on unwind.
The allocation strides are 56, 48, 128 and 200. The middle two tree
arms iterate via 0x51dcf80 and 0x51e0a80. The last flat arm calls
0x585ab30 before freeing. Both normal and exceptional paths call
0x5a4d200 with the base address. The final optional pointer at +0xf0
selects the indirect tail jump at 0x5a54024 through table offset zero.

The slice skips empty input. Each 56-byte row tests another high-bit
sentinel at +8 (0x57d7484). The flat arm frees a buffer with stride 32,
the tree arm consumes 0x51df460 and exception cleanup uses 0x57d6af0.
The slice has two emitted copies in the build. Only the symbol referenced
by the three parent calls is selected.

## Implementation and comparison

beat7.rs models four deque-or-tree fields, a writer, a context with a
callback and a 12-byte tail. Layout inferences draw on the MIT packets
RE-012-node115-node-runtime-rejection-task and
RE-008-node115-consensus-identity-batch-29. The opaque payloads, registration
behavior and task type are representatives. The
constructor and true writer behavior are outside this implementation.

| FDE | Attribution | Raw equal | Outside object relocations |
| --- | --- | ---: | ---: |
| 0x5a53da0..0x5a540f3 | Consensus tracker | 766/851 | 755/755 |
| 0x57d7420..0x57d7554 | rust-core slice | 291/308 | 288/288 |

bodies.bin contains the unlinked compiler bytes in table order. census.json
records all differences, symbols, destinations and masks. Each mask is a
four-byte PLT32 or GOTPCREL field with addend -4. Assigning the checked
target placements reproduces both bodies. This is conditional on placement.
The two RELATIVE slots at 0x64df4a0 and 0x64df4c0 resolve to 0x635de30
and 0x1680cab. Allocator and panic roles are inferred from object symbols.
The resume stub reaches JUMP_SLOT 0x64ee178 for _Unwind_Resume.

The standalone first-map drop at 0x5a40830..0x5a40910, reached at
0x5a722d9, also qualifies. Its eight compiler references agree with
the parent on both symbols and destinations. In particular all three
slice calls use the exact same symbol as the parent. This constrains
the layout at this copy of a previously matched generic body. The
other copies are outside scope.

The same build qualifies the already recorded 0x5a43dc0, 0x5a432b0,
0x5a41b00 and 0x57d6af0 outside relocations. No extra credit. offline.log
lists all other helper length mismatches as compiled and target sizes.
With the default ThinLTO import limit 0x5a40290 also qualifies but the
slice expands to 934 bytes. Swapping the two plain-row fields preserves
the 851-byte length and produces 200 differences outside relocations.
With two codegen units the parent shrinks to 715 bytes. Following the
two dying_next relocations in field order and the one in the nested
slice yields three 938-byte iterators. At 0x51dcf80 and 0x51e0a80
20-byte keys with 24- and 104-byte values match outside relocations.
Replacing the keys with 16 bytes and widening the values to preserve
the strides leaves 260 and 228 differences respectively. The inner
8+24 iterator still qualifies at 0x51df460 in both cases. These
comparisons constrain layouts without uniquely identifying Rust types.

Each unmasked low-bit mutation fails comparison, every linked low-bit
mutation fails exact equality, and truncating either extent fails.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0. The build
uses the repository's locked allocator dependencies offline, 16 codegen
units, opt-level 3, ThinLTO import limit 60 and overflow checks off
for the primary comparison. The script also compiles each control.
Only compilation and static inspection are used. offline.log records
versions, input hashes, clean build summaries and both comparison runs.

```sh
d=research/work-items/RE-008-i3926-heartbeat-drop-5a53da0
for n in 1 2; do
    bash "$d/build.sh" "work/beat7solo$n"
    python3 -B "$d/census.py" "work/beat7solo$n"
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Results and limitations

Two complete relocation-qualified FDEs. Neither is raw-equal.
Original types, codegen partition, writer and iterator internals, callback
table and data identity, global link placement, CFI and LSDA remain open.
No change to the consensus identity gate. Next rebuild the iteration and
initialization at 0x5a71aa0 with a 20-byte key and 104-byte payload.
