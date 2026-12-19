# RE-005 #3912 · Pretty JSON cancellation rows at 0x255ccc0 and 0x2524b60

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis on 5f2374a292. Component action-wire, vendored-crates
dependency. Can both cancellation sequences reproduce the observed empty path
and the distinct order and client-order ID loops?

## Observations

The [dispatcher and writer packet](../RE-005-action-pretty-25e33a0/)
binds Action, Cancel, type and cancel at the call at 0x2bca8ee.
The 780-byte parent at 0x25e5ac0 references cancels at displacement
+116, calls 0x255ccc0 at +195, then tests rax. The equally long
CancelByCloidAction parent at 0x25e2570 calls 0x2524b60 instead.

The complete .text interval [0x255ccc0, 0x255d38b) has FDE 0xd218c8.
The data and count loads at 0x255ccdf and 0x255cce3 use offsets 8 and
16. The byte 0x5b is written at 0x255cd07. Zero count jumps to
0x255d26b, restores the previous depth and writes 0x5d at 0x255d27d.
Otherwise the count is shifted by four and each iteration advances
16 bytes at 0x255cd4f. The two calls to 0x26077c0 at 0x255ceaf and
0x255cf47 reference one-byte keys a and o. A dword at row +8 goes to
0x243bf10 and a qword at row +0 goes to 0x243c060. The last iteration
branches to 0x255d1c9. It checks depth, decrements it and writes LF at
0x255d1f4. Positive remaining depth and zero indent width still store
the length at 0x255d28a. The closing byte is written at 0x255d297.

The second dispatcher block calls 0x25e2570 at 0x2bca46f with
CancelByCloid and cancelByCloid. Its sequence spans [0x2524b60,
0x25251f8), FDE 0xd1effc. The two loads at 0x2524b7c use the same
vector offsets. Empty input jumps from 0x2524bb2 to 0x252502e.
The nonempty path computes count times five times four and advances
20 bytes at 0x2524bfd. Keys asset and cloid go to 0x26077c0.
The dword at +16 goes to 0x243bf10. The call at 0x2524e3c passes
a zeroed 34-byte destination and the 16 bytes at the row base to
0x2630fd0. The empty and nonempty closing brackets are distinct at
0x252503f and 0x25250f8. A single memcpy load at 0x2524bce feeds
four calls through rbx. The
[earlier survey](../RE-002-node115-json-l1map-pair-seq/offline.log)
reported no compiled body here.

## Reconstruction and controls

The [probe](driver.rs) uses the repository Asset and either Oid or Cloid in a local
two-field Serialize implementation. The field widths and digit writers
support unsigned 32-bit asset and unsigned 64-bit order id. The client ID path is consistent with fixed-size hex text. The type
names and the use of Vec are inferred. The probe keeps the tagged
writers in scope, calls the real serde_core collect_seq via Vec, and
uses two codegen units with ThinLTO. Both local parents are 804 bytes and
call a five-byte tail jump to collect_seq. No parent or jump gets credit.

[build.sh](build.sh) uses the locked RE-010 harness, a scratch copy of
serde_json 1.0.154 with the earlier borrowed Vec writer profile and
indent append, and direct writer reborrows for arrays. [empty.py](empty.py)
preserves the parent depth when opening a known-empty array and closes
it immediately. The split control omits just this specialization and
produces 1922 and 1844 bytes respectively. The profile is specific to this writer.

[bodies.bin](bodies.bin) holds the unlinked symbol bytes.
[census.json](census.json) records all 38 and 33 four-byte x86-64 RELA
fields (PC32, PLT32 or GOTPCREL, addend -4). Raw equality is
1589/1739 for order IDs and 1559/1688 for client IDs. Both object and
linked code match 1587/1587 and 1556/1556 outside those fields. CIE and FDE range and program match with no LSDA. All
references are checked separately against both links. Flipping one bit
in each fixed byte fails the comparison. Each masked mutation changes
a PC-relative destination. A short body fails.

A detached checkout exposed a replay blocker in the parent packet.
Changing the absolute Cargo remap flag changed Rust symbol hashes and
linked helper placement despite byte-identical objects. The shared
replay check requires exact records within a build pair. Across roots
it ignores Rust hash suffixes, LLVM and anonymous symbol IDs, and local link
addresses, FDE addresses and linked helper digests after resolving the
bindings in each link. For local wrapper telemetry this also drops the
four tag displacements and the parent call displacement at offsets
7, 27, 48, 69 and 96. Both censuses retain original records. Object
bytes, relocation geometry, target records, helper comparisons and
unwind checks stay pinned.

## Open differences

The u32 helper is reached through a jump to a 321-byte itoa body
matching off relocations with equal CFI. The u64 helper has equal CFI
and length 322 but differs at +277 and +278. The target tests unsigned
rax > 20 and the build tests rax >= 21. Reserve and key lengths are
127/142 and 522/520 (build/target), with different CFI. The hex helper at 0x2630fd0 has
lengths 311/260 and different CFI. The panic and
subtraction handlers have size and unwind checks only. Addition matches
off relocations. The five diagnostic locations differ. The memcpy calls
use GLOB_DAT. No vtable dispatch was observed. Helper closure, final
data and relocation placement and component identity remain open.

## Replay

Linux x86-64 with rustc 1.95.0, binutils 2.42, Python 3 and pyelftools
0.33. Run from the repository root with fresh outputs. The ELF files
are only read. See [offline.log](offline.log).

```sh
q=research/work-items/RE-005-action-cancel-seq-255ccc0
export CARGO_TARGET_DIR="$PWD/work/rowseqdeps"
bash "$q/build.sh" work/pair74c
bash "$q/build.sh" work/pair74d
python3 -B "$q/census.py" --builds work/pair74c work/pair74d
python3 -B "$q/census.py"
objdump -d -Mintel --start-address=0x255ccc0 --stop-address=0x255d38b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2524b60 --stop-address=0x25251f8 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x243c060 --stop-address=0x243c1a2 artifacts/node/115/hl-node
objdump -d -Mintel -C work/pair74c/oid/ordinary/tagged_arm_rmp | grep -A90 '^.* <serde_json::ser::digits>:$'
python3 -B -m unittest -v tests.test_action_wire_evm_pretty_115 tests.test_action_wire_enum_calls_115 tests.test_action_wire_cancel_binding_115
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

To regenerate, add --write to the paired replay, run
`python3 -B "$q/register.py"` and `make catalogue`.
