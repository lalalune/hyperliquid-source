# RE-005 #3912 · CSignerAction in the pretty JSON serializer

Action-wire, first-party Rust. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 6ba605ccaf. Can the whole writer containing the previously
matched nested Time call be reproduced?

## Observations

ELF VAs. The only direct E8 displacement in .text to 0x46da510
comes from 0x36afec1 in the Action dispatcher at 0x36aef70.
RE-005-i3912-csigner-time supplies the replay of the 100-byte call
block and the Action, CSigner, type and CSignerAction literals.

FDE 0x12bcd04 spans [0x46da510, 0x46da971). The byte read at +14
controls three paths.

| Byte | Name and length | Operation |
|---|---|---|
| 0 | unjailSelf, 10 | Shared call at 0x46da549 to 0x471c540 |
| 1 | jailSelf, 8 | Same call, zero result on normal return |
| Remaining branch | voteJail, 8 | Two fields through 0x471d200 at 0x46da570 |

The third path passes the address at input +1 to 0x459eb40 with
Address and length seven. It boxes a 64-byte value under CSigner,
then appends signer. The second field passes input +24 and Time to
0x45a08d0 at 0x46da768. Its key is jail_until, length ten. Growth
uses 0x64e5f98 at both sites, and the normal finish calls 0x467e840.
The census preserves the calls, indirect slots, literal addresses,
error cleanup and unwind targets. No vtable dispatch identified.

## Interpretation and comparison

The independent Rust driver models a three-variant enum, the existing
CSigner and an additional Time around the Time in user.rs. The
comparison covers the tagged serializer only. It does not prove decoder
acceptance of other discriminants, the source names of private types
or the surrounding Action layout. The outer enum retains this one arm.

The earlier eight-unit derived probe in RE-005-i3912-csigner-time
gave 771 bytes. Here the writer is outlined and the serde struct
variant field method is inlined. Taking function pointers keeps the
variant arguments and the address and time writers available. Omitting
only the struct variant pointer produces **the same 1121-byte extent**
with 487 differences outside its own RELA fields, first at +82.
The rejected bytes and relocations are retained. Its call has lost
the explicit name and stack arguments. Equal length alone misses this.

Two clean builds agree. Object bytes match at 999/1121 positions
and at 993/993 outside 32 four-byte PC32, GOTPCREL or PLT32 fields
with addend -4. Linked bytes pass with the same masks. One bit is
flipped per byte. Unmasked mutations and short and long candidates
fail, while masked mutations change their resolved operands.
CFI agrees excluding CIE distance, personality displacement, initial
PC and LSDA displacement. All 97 LSDA bytes at 0x348354 agree.

## Limits

The Address helper agrees outside relocations over 295 bytes.
Allocation error and cleanup panic also agree. The following extents
differ. These are helper observations only.

| Referent | Node bytes | Build bytes |
|---|---:|---:|
| Unit variant | 924 | 691 |
| Struct variant | 595 | 670 |
| Time | 279 | 615 |
| Struct variant end | 568 | 244 |
| Allocation and sized free | 194 and 165 | 178 and 152 |
| Field growth | 100 | 88 |
| Two Content drops in node, one in build | 1005 each | 1101 |
| Cleanup at 0x46eb8b0 | 192 | 176 |

The earlier Time packet matches the 279-byte helper in a different
build. Placement, transitive calls, personality equivalence and full
component identity remain open. No gate change. Next isolate which
callers keep Time outlined in the same build as this writer.

## Replay

Run from the Linux x86-64 repository root with cached dependencies
and fresh directories under work/l83. Static only. The script builds
a scratch copy of vendored serde with explicit inline choices and
uses the locked RE-010 harness. Driver settings include rustc 1.95.0,
opt-level 3, ThinLTO, one unit, overflow checks and
`-Zmutable-noalias=no` via crate-scoped RUSTC_BOOTSTRAP. These are
build hypotheses. Original flags are unknown. See build.sh and
offline.log for exact options, versions and hashes.

```sh
d=research/work-items/RE-005-i3912-csigner-pretty
unset CARGO_TARGET_DIR
bash "$d/build.sh" work/l83/ca
bash "$d/build.sh" work/l83/cb
python3 -B "$d/census.py" --builds work/l83/ca work/l83/cb
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Initial recording adds --write to the paired check. Initial
registration uses `python3 -B "$d/register.py"` then `make catalogue`
after staging the packet.
