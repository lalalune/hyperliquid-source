# RE-005 #3912 CancelByCloidAction clone at 0x5b5c430

Action-wire, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Baseline 441d5568df. Does the action clone copy each cancellation by
field or copy the entire row buffer? One first-party FDE, no twin or
helper registration and no gate change.

## Observations

In [Action::clone](../RE-005-i3912-action-clone/) at 0x5b3ea20 the
selector subtracts 0x86 and uses index 20 on borrow. Signed word 4
at table 0x93dcdc points to 0x5b3f0ec relative to the table base.
That arm passes the payload at +8 to 0x5b5c430 via 0x5b3f0f3, copies
32 bytes from the returned storage and sets tag 0x8a at 0x5b3f109.
The parent packet's action model names index 4 CancelByCloid.

The callee spans [0x5b5c430, 0x5b5c4e2). At 0x5b5c43b it reads length
from +16, computes 20 times length with two LEAs, then compares the
length with floor((2^63-1)/20). Overflow passes zero alignment to
the error path. Zero size takes 0x5b5c4c4, using pointer value 4 and
capacity zero. A nonempty valid list calls the allocator at 0x5b5c47b
and copies the entire buffer with one memcpy at 0x5b5c49b. A null
allocation reaches 0x5b5c4d4 with alignment 4. The byte at +24 is
copied after the list. No vtable or literal load observed.

## Inferences and limits

[action.rs](action.rs) models the rows as a u32 asset and 16-byte
client ID and the last byte as a boolean, following the parent's
payload model. The clone alone establishes stride, alignment and byte
copies. It cannot distinguish element field order or prove the original
Copy trait bounds. A slice copied with to_vec gives the observed store
order. Substituting Vec::clone in the same wrapper gives 164 bytes
with early writes to the destination. Both model valid input only.

Two independent offline builds agree on the entire 178-byte STT_FUNC.
166 bytes agree raw and all 162 outside four object GOTPCREL fields
agree. [census.py](census.py) checks offsets, call instructions, symbol
roles, addends, each resolved slot and .rela.dyn entries. Allocation
and error bindings at 0x64df480 and 0x64df498 resolve to 0x6355830
and 0x141e264. Their roles are inferred from the object symbols and
call arguments. Their target hashes are recorded without a compiled
helper comparison. Slot 0x64df508 imports memcpy. Runtime resolution,
helper identity and linked ELF identity remain open.

[offline.log](offline.log) records 16 equal CFI rows, absent LSDA,
both rejected one-byte extent changes and all 178 rejected single-byte
XOR-1 mutations including displacement fields. No raw-equal FDE.

## Reproduce

Linux x86-64, Rust and Cargo 1.95.0, Python 3.12, pyelftools 0.33,
GNU binutils 2.42. Static only. Use fresh directories. The allocator
comes from the existing locked action clone graph. The probe emits
objects with ThinLTO, overflow checks and four codegen units.

```sh
p=research/work-items/RE-005-i3912-cloid-clone
b=artifacts/node/115/hl-node
sha256sum "$b"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -Mintel -d --start-address=0x5b3ea20 --stop-address=0x5b3fd42 "$b"
objdump -Mintel -d --start-address=0x5b5c430 --stop-address=0x5b5c4e2 "$b"
readelf -rW "$b" | grep -E '00000000064df(480|498|508) '
for k in a b; do bash "$p/build.sh" "work/cloid146$k" >"work/cloid146$k.log" 2>&1; done
python3 -B "$p/census.py" work/cloid146{a,b} >work/cloid-replay146.log
diff -u "$p/offline.log" work/cloid-replay146.log
python3 -B -m unittest tests.test_action_clone_115 tests.test_action_wire_compiler_windows_115
```

Initial capture used --record, then --register via upsert_windows in
the action-wire shard, followed by make catalogue.
