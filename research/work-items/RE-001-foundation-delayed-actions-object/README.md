# RE-001 #3906 · ActionDelayer delayed_actions object visitors

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d4e978a370. Do the MessagePack and JSON object paths agree
with the array paths on the value readers and the 40-byte cleanup loop?

## Evidence

ELF VAs. Each row is a whole .text FDE and a complete compiled STT_FUNC.
The six-field ActionDelayer readers reference delayed_actions and call
the dispatchers below from 0x1bdd2e2 and 0x1bdd485 for MessagePack
and 0x1f434b9 and 0x1f435fd for JSON.

| Dispatcher / site | Object visitor | Raw equal | Outside fields | LSDA |
|---|---|---:|---:|---:|
| 0x18f38a0 / 0x18f39d5 | 0x27ba880..0x27babeb | 796/875 | 795/795 | 68 |
| 0x2d89740 / 0x2d89975 | 0x2789770..0x2789b0b | 838/923 | 835/835 | 76 |

The MessagePack key path loads Time at 0x27ba94e. At 0x27ba984
the object calls 0x1b447c0, the value reader used by the array via
0x27e81f0 and 0x1c09020. It reaches 0x18edd30 through 0x2684690.
The JSON object at 0x27898ec calls 0x1e3d700, also used by the array
via 0x2806dd0 and 0x1de2800. It reaches 0x1f5ab90 through 0x2675fd0.
Both terminal readers load the six-element DelayedAction name.
The multipliers at 0x2676030, 0x22f9bc3 and 0x22f9c23 agree on 328.

The four paths share builder 0x2d9e630, tuple drops 0x22f9b80 and
0x2774f80, and vector drop 0x2777430. The object visitors use growth
slot 0x64e64f8. Both call the first tuple drop while walking rows
and the second on a separate cleanup path. Substituting one for the
other passes the mask and fails destination validation.

## Implementation and comparison

The [prior JSON experiment](../RE-001-foundation-link-json/) yielded
974 or 850 bytes and left the inlined loop open. This replay builds the
[locked array harness](../RE-001-node115-action-delayer-27e3bc0/src/lib.rs)
with the RE-008 fam_a_decode exchange records. It asserts a 328-byte
DelayedAction and 40-byte Time and Vec pair. Four units yield 816
and 842 bytes. Eight reproduce both complete loops in two clean builds
with identical map_rows objects. The compiler partition and nominal
Rust types are inferences.

Two relocation-qualified visitors, zero raw-equal, zero unmatched in
the selection. [census.json](census.json) records hashes, all byte
differences and 42 four-byte PC32, PLT32 and GOTPCREL fields with
addend -4. The [log](offline.log) records exact CFI instructions, 144
LSDA bytes, symbols, destinations and controls. Both literal checks,
slot resolution and unwind PLT checks pass. JSON read.rs line 570
column 9 matches with a different path. No other equal-length FDE
passes either mask. Each of 14,384 bit flips, both shifts, length
changes and both tuple substitutions per body fail.

## MessagePack value control

The complete VecVisitor any_inner at 0x1b447c0..0x1b44f2e agrees on
1765/1902 bytes raw and 1758/1758 outside 36 fields. Thirty bodies
pass this mask. Only the called one matches all destinations. The
replay checks CFI, 56 LSDA bytes and every relative target of the
225-entry and 18-entry tables at 0x577f80 and 0x578304 against the
object's PC32 relocations. At +0xc8 the addend is 896 for the second
table, versus -4 at +0x86. The short-read message agrees. Four decode.rs
locations agree on line and column with different paths. No helper,
peer or array credit.

## Reproduce

Run at the repository root on Linux x86-64 with cached dependencies,
rustc 1.95.0, Python 3.12.3, pyelftools 0.33 and GNU binutils. Use fresh
directories. Locked offline release, ThinLTO, overflow checks, v0 symbols
and saved objects. No probe or capture execution.

```sh
set -eu
d=research/work-items/RE-001-foundation-delayed-actions-object
bash "$d/build.sh" work/del30a 8 6 4
bash "$d/build.sh" work/del30b 8
python3 -B "$d/census.py" work/del30a/o8 work/del30b/o8 work/del30a/o4 >work/del-replay.log
cmp "$d/offline.log" work/del-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
for r in 27ba880:27babeb 2789770:2789b0b 1b447c0:1b44f2e; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} artifacts/node/115/hl-node
done
```

Use --write on the census command to regenerate census.json and bodies.bin.
Register on the base with `python3 -B "$d/register.py"` and `make catalogue`.

## Limits

The builder measures 3049 vs 459 bytes and both tuple drops 209 vs
195. MessagePack Time measures 2675 vs 742. JSON Time, sequence,
peek_error and custom error measure 163 vs 455, 679 vs 647, 207 vs
102 and 110 vs 123. The MessagePack custom error, JSON has_next_key
and vector drop qualify outside their fields. Nested action semantics,
allocator, vtables, personality, transitive data and independent link
placement remain open. No gate change. Next isolate which imports
make both tuple drops 14 bytes longer.
