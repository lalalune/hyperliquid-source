# RE-007 #3916 · SettledOutcomeHistory cleanup at 0x18796c0

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Input revision 8a4fa93cf6. The [SpotClearinghouse cleanup](../RE-007-risk-spot-clearinghouse-drop/)
reached a 712-byte function where the preceding probe emitted 755
bytes. Can a change to the consumer alone explain the difference?
The full extent and its six direct helper bodies agree under the
placement checks below. Only the rust-core history drop is registered.
The six helpers already have windows. No first-party or gate change.

## Reproduce

At the repository root on Linux x86-64 with pinned dependencies present

```sh
p=research/work-items/RE-007-risk-settled-outcome-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/settled-outcome-drop.log
cmp "$p/offline.log" work/settled-outcome-drop.log
python3 -B "$p/register.py"
make verify catalogue-check
```

[run.sh](run.sh) shares the [dispatcher's](../RE-007-risk-spot-clearinghouse-dispatch/)
locked allocator-api2 build and 16-unit MIT type library. [entry.rs](entry.rs)
retains the history and enclosing SpotClearinghouse destructors. Rust
1.95.0, opt-level 3, checked overflow, ThinLTO with import limit 75,
linker true. Only relocatable objects and static ELF inputs are analyzed.
Two four-unit consumer builds agree. With three units the history body
has 622 bytes and 28 fields. With sixteen it has 755 and 33. The latter
hash reproduces the earlier miss. It also equals the pre-link hash
for 0x3000ef0, reached from the other SpotClearinghouse cleanup at
0x30306c0. See [the separate 755-byte body](../RE-001-node115-foundation-p07-seqmap-rmp-readers/bodies.bin)
at file offset 11652. This isolates an effect of compilation
context. The original build graph and source-level uses are unknown.

## Observations

Linux ELF VAs, exclusive ends. [offline.log](offline.log) includes the
caller and body bytes, input digest, tools, frame data, controls and
helper hashes. [records.json](records.json) preserves all field offsets,
symbol identities, addends, resolved bases and hashes.

* In 0x18a7e30..0x18a84f2, 0x18a8328 tail-jumps and 0x18a84df calls
  the history cleanup on the +0x3b8 member. In 0x197a6c0..0x197ea63,
  0x197c6a4 and 0x197e8c9 pass RSP+0xc70. Both previous compiled
  callers associate both references with SettledOutcomeHistory.
* 0x18796c0..0x1879988 has FDE 0x108a438 and LSDA 0x1a6be8.
  The CIE, CFA program, personality, LSDA, seven call-site rows, types
  and filters agree. The normal path calls 0x23248a0 at +0x56 and
  0x23257d0 at +0x13a. Capacity scaling at +0x67, +0xcf and +0x14e
  gives 192, 24 and 96 bytes per entry. The final two releases scale
  by eight. These agree with the model's three indexed maps and two
  ID deques. Strides alone cannot establish the original field types.

## Comparison and limits

[verify.py](verify.py) finds 595/712 bytes equal raw, 588/588 equal
outside 31 four-byte RELA fields. S+A-P at observed destinations gives
all 712 bytes. Eight PLT32, six PC32 and seventeen GOTPCREL fields have
zero placeholders, addend -4 and twelve distinct bindings. No other
mask. Both one-byte boundary shifts, a bit flip in each byte and 188
field corruptions fail. Across replays only generated symbol IDs can
vary while preserving aliases.

The two hashbrown source locations each recur three times. The raw/mod.rs
suffixes and coordinates 2489/9 and 169/43 agree, with 75-byte object
and 69-byte target paths. Three RELATIVE slots and the unwind import
are checked. Complete data, vtable and final link placement remain open.

| Direct helper | Bytes | Role in the model |
|---|---:|---|
| 0x23248a0 | 163 | Settled outcome element loop |
| 0x23257d0 | 148 | Settled question element loop |
| 0x18943d0 | 94 | Question vector cleanup |
| 0x1893e40 | 40 | Outcome vector cleanup |
| 0x187ec50 | 180 | Outcome to question map cleanup |
| 0x1890b10 | 213 | Question map cleanup |

All six match outside their own fields and after placement. Of 30
operands, 28 have symbols shared with the history drop and all resolve
consistently. The two additional calls belong to 0x23257d0. Its
58-byte bucket cleanup at 0x2304c50 agrees outside fields. Its 730-byte
tree destructor at 0x24722c0 has 14 residual bytes. At +0x43 and
+0x1ac the target moves RBX to RDI before clearing EAX with a move.
The probe reverses the two moves. These bytes remain unmasked. A separate
[container probe](../RE-002-node115-hashbrown-residual-containers-link/linked-code.bin)
already matches the linked tree bytes using representative types.
That evidence does not resolve the difference with this consumer.
The transitive cleanup and runtime equivalence remain open.

The following two hashes from the repository root agree with the
sixteen-unit control and the nested **target** respectively.

```sh
cd research/work-items
dd if=RE-001-node115-foundation-p07-seqmap-rmp-readers/bodies.bin bs=1 skip=11652 count=755 status=none | sha256sum
dd if=RE-002-node115-hashbrown-residual-containers-link/linked-code.bin bs=1 skip=44362 count=730 status=none | sha256sum
```
