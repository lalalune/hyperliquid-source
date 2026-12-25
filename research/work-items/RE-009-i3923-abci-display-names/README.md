# RE-009 #3923 | How does ABCI write user_to_display_name?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e39dc64b08. Static comparisons only. No gate change.

## Observations

The checkpoint writer at 0x3c13960 calls 0x3d36540 at 0x3c14e52.
The latter is already registered by [wave 12](../RE-009-i3923-abci-rmp-serde-wave12/).
Its label there gives a key length of 24. The ELF itself selects
`user_to_display_name` at 0x7ba454 via 0x3d3655e, with **20** in edx
at 0x3d36565. The named path calls 0x41c6110. At 0x3d36659 it calls
the sequence. No credit taken here for that parent.

At 0x4186d4a a dword tag of 2 selects two pointer spans. The other
path uses a stored count. The step at 0x4186ebb advances by 48 and
0x4186ec7 selects +24. The alternate step calls 0x37c3960.
The call at 0x4186ef9 supplies the two pointers to the element.
At 0x41ac4c0 and 0x41ac4d9 it emits the identifier and then the string
via 0x41cf6c0 and 0x41d35d0. The buffered path at 0x41ac57e and
0x41ac597 uses 0x41ce910 and 0x41d31e0. Only the first writer in
each pair calls the hex adapter slot 0x64e4d08. Both paths end the
tuple. The jump at 0x41ac52e is a tail transfer through 0x64df4a0.

| ELF .text FDE | Bytes | Raw equal | Fixed equal | Relocations | Same-length hits |
| --- | ---: | ---: | ---: | ---: | ---: |
| [0x4186d30,0x4186fc4) | 660 | 626 | 624/624 | 9 | 1/36 |
| [0x41ac410,0x41ac69d) | 653 | 604 | 597/597 | 14 | 2/61 |

0x227df20 also matches the element outside relocations. We select
only the destination at 0x4186ef9 and follow the corresponding
compiler symbol from the map writer. 0x417ac6d also calls the selected
element from a different traversal with a 56-byte step. The sequence
follows its ABCI parent and the [inventory](../RE-009-node115-abci-inventory-v2/).
The shared rmp-serde element is tagged vendored-crates under ABCI and
excluded from first-party totals.

Registration (2026-12-23): main gained a window for the element
(`node115-i3929-p20-rmp-pairs-41ac410`) before this packet landed.
[census.py](census.py) registers only 0x4186d30. The element row stays
here as an independent rebuild without credit.

## Inference and comparison

[display.rs](display.rs) uses a borrowed deque/tree map with a 20-byte
User key and String value. Rust source names and exact types remain
inferred. The separate retention vector keeps String tuple methods
visible to the compiler. It is harness-only. The probe extends the
[quote-token harness](../RE-009-node115-abci-rmp-l1map-quote-token-status-serialize-field/)
and [token implementation](../RE-009-i3923-abci-aqav2-token/).
The scratch rmp-serde source changes only inlining attributes. The
sequence and tuple element methods stay out of line. The compiler
tree step uses a five-byte tail wrapper which the checker follows.

Both independent builds match. [census.json](census.json) records
target bytes, bindings, controls, helper bodies and unwind records.
[bodies.bin](bodies.bin) holds both complete compiler STT_FUNC bodies
in table order. Only four-byte ELF RELA fields with addend -4 are
masked, 14 PLT32, 8 GOTPCREL and 1 PC32. Placed CIE and FDE records
match, as do the 21 and 33 encoded LSDA bytes. The overflow Location
at 0x6481ff8 has a different source path and line (525:17 versus
528:17 in the scratch build after three attributes). No vtable
reference identified. Every fixed byte flip, redirected operand and
one-byte extent error is rejected. Increasing the User size changes
13 fixed bytes. Omitting the iterator size_hint inline hint widens the
tag test and changes 245 fixed bytes. Both controls remain 660 bytes.

## Replay

Linux x86-64, Python 3.12, Capstone 5.0.7, pyelftools 0.33, Rust
1.95.0, serde 1.0.228, rmp 0.8.14, rmp-serde 1.3.0. Release -O3,
ThinLTO, 16 codegen units, overflow checks, -Csave-temps, three jobs.
Use fresh roots with the locked dependencies cached. No linked
program runs. The optional --fetch step uses only the lockfile.

```sh
p=research/work-items/RE-009-i3923-abci-display-names
for pair in 3c14e40:3c14e60 3d36540:3d3666a 4186d30:4186fc4 41ac410:41ac69d 417ab80:417ad66
do
  objdump -d -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
python3 -B "$p/rebuild.py" work/names-a --fetch
python3 -B "$p/rebuild.py" work/names-a
python3 -B "$p/rebuild.py" work/names-b
python3 -B "$p/verify_display.py" work/names-a work/names-b > work/names.log
cmp "$p/offline.log" work/names.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append --save to the verifier for initial capture. On an unregistered
base run `bash "$p/register.sh"` and `make catalogue`.

[offline.log](offline.log) retains helper failures. The tree body is
506 vs 538 bytes. Hex and String elements are 405 vs 357 and 284 vs
314. Tuple ends are 504 vs 489 and 346 vs 324. Array length, reserve
and sequence end match outside their relocations. No helper credit,
linked placement or whole-node identity claimed. Can the two tuple
ends be recovered with the target's exact error propagation?
