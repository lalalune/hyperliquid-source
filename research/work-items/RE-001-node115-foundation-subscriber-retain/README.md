# RE-001 #3906 | Which map operation releases these bounded senders?

Foundation, Linux x86-64 node #115. ELF VAs in `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 42f46792e2d49e2dabc01c1bbab27d7f56f91bf9. New evidence MIT.
Static only. No gate change.

## Observations

At 0x4f29497 the lock scope 0x4f28c80 calls 0x4fccd50. That function
passes the address at owner +0x6b0 and a stack reference at 0x4fccf02.
The callee tests the capacity niche 0x8000000000000000, calls 0x57f1880
on the ring branch and loops over 0x5151e00 on the tree branch.
These are the [previously compared predicate bodies](../RE-001-i3917-bridge-retain-predicates/).
The [log](offline.log) records both incoming calls, helper comparisons,
FDE addresses, CFI, LSDA and resolved operand fields.

| Complete .text FDE | Allocation | Raw equal | Equal outside fields |
| --- | --- | ---: | ---: |
| [0x4de2560, 0x4de2a46) | Foundation L1Map retain | 1203/1254 | 1202/1202 |
| [0x5b6ebc0, 0x5b6ee00) | rust-alloc Vec collection | 537/576 | 524/524 |
| [0x5b4ca90, 0x5b4cbda) | rust-alloc vector element destruction | 309/330 | 302/302 |
| [0x5b0d620, 0x5b0d6d5) | rust-core unwind row drop, twin | 166/181 | 161/161 |

At retain +0x24d and +0x28b the zero test of the word at returned
offset 24 ends iteration. Each removed row decrements the count at
handle +0x1f0. The last sender calls 0x581b8c0 at +0x2d4 and can
dispatch through the waker table at +0x31e.
Strong release uses slot 0x64e5b80, also used during unwind. Both
branches retest the representation and compare the length against
32 with unsigned setb (+0xb1 and +0x360). Thus 31 permits demotion
and 32 does not. On demotion the tree is emptied before conversion.
The two calls at +0x146 and +0x3f0 select the same 576-byte function.
It checks the row count against floor(isize::MAX / 40), skips allocation
for zero and copies rows with stride 40. At +0x15e it tests the first
word of the 16-byte value before storing the row.

## Inference and controls

The [probe](main.rs) uses a 20-byte key, an exclusion set and a real
Tokio bounded sender. [retain.rs](retain.rs) extends a scratch copy
of [L1Map](../../../src/node115-base/src/l1_map.rs) using its existing
demotion logic. The predicate follows the MIT RE-001-i3917 probe.
The wrapper alone cannot determine predicate polarity. Both specialized
predicate bodies match outside their source relocation fields with equal
CFI and LSDA. Their target operands are checked separately. The resulting
model removes listed keys and drops their handles before demoting.
No component credit is transferred from the callers.

A u64 tail on the sender record gives the right retain length but
a 558-byte conversion. The control copies the 16-byte value without
the additional null check. An eight-byte array and a pair of u32s
expressed as an array give identical linked code for both functions.
This narrows the layout without identifying the original tail type.
The scalar witness in the [sender drops](../RE-001-node115-foundation-subscriber-drops/)
still accounts for the destructor. Field names and message type remain inferred.

## Exceptional cleanup

The conversion at +0x21a calls 0x5b11fc0 on unwind. Its first call
at +7 goes to 0x5b4ca90, which walks the initialized rows using the
length at +16, buffer at +8 and sender at row +24. During unwind this
walk calls 0x5b0d620 at +0x12c on remaining rows. The wrapper frees
the storage on either path through slot 0x64df4a0.

The ordinary vector drop emitted inside the conversion build is 426
bytes against 94. A separate guard probe uses Vec of ManuallyDrop rows
and destroys the initialized slice once. Retaining both functions by
address reproduces the 94-byte wrapper including its call and allocator
operands, CFI and LSDA. This control is already registered and gets
no additional credit. Its source address differs from the compiler's
426-byte drop glue. These bodies do not form one fully linked match.

The fresh row comparison uses the actual destination of the new
element walk. All five destinations and all other bytes agree with
0x57d7ed0. The two sites have distinct extents. Count one row
destructor behavior across both. Excluding this twin leaves three new
windows covering 2,160 bytes, of which 2,049 match raw.

## Reproduce

Run at repository root on Linux x86-64 with Bash, Rust/Cargo 1.95.0,
Python 3, pyelftools 0.33, Capstone and GNU binutils. Only the locked
fetch may require network access. [build.sh](build.sh) verifies the
L1Map source, the sender packet and the locked RE-008 inputs. It builds
the harness twice and two controls. No linked executable is run.

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes/Cargo.toml
p=research/work-items/RE-001-node115-foundation-subscriber-retain
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4de2560 --stop-address=0x4de2a46 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5b6ebc0 --stop-address=0x5b6ee00 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5b11fc0 --stop-address=0x5b1201e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5b4ca90 --stop-address=0x5b4cbda artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5b0d620 --stop-address=0x5b0d6d5 artifacts/node/115/hl-node
```

[check.py](check.py) requires identical linked images across both builds
in the same checkout. The [compiled bytes](bodies.bin) are in table order.
The [records](windows.json) pin body hashes and 38 four-byte PLT32 or
GOTPCREL fields. Addends are -4 except for the section-relative PLT32
at element walk +301 with addend 39452. The sibling header-index comparator
checks each source symbol and target destination, including RELATIVE
addends and unwind PLT. It rejects a shortened and extended body and
single-bit changes at every byte including the displaced operands.
Registration uses the same command with `--register` then `make catalogue`.

## Limits

Four relocation-qualified, zero raw-equal, zero unmatched among the four
selected FDEs. All four LSDAs match. The first three rebuilt functions
have four extra trailing CFI zero bytes. Row CFI matches exactly.
Already registered helpers receive no additional credit. Iterator destruction, list close, reserve
and Arc finalization match outside source fields. The dying iterator
step is 958 versus 938 bytes and vector cleanup is 426 versus 94.
The helper checks leave transitive calls, panic data, waker identity,
allocator internals, CIE, personality and whole-ELF placement open.
Next isolate the 20-byte difference in the iterator step at 0x51e8020.
