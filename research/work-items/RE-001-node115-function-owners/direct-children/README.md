# RE-001 #11362 · Recursive L4 children field

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d900575bc3d1c3ac9e96058de9d200f2894333ec. Only this folder.
Propose one foundation / vendored-crates registration in info-api context
for the rmp-serde 1.3.0 field at ELF VA 0x260fa80..0x260fb40, FDE
0xd2eefc. Historical class unknown. Retain the existing reserve and
collector windows without additional coverage credit.

## Evidence

RE-012-snapshot-direct-children-{key,array}-115 traced the inline key
and two calls in the array path. The new comparison binds the field
to compiled Rust and closes the return edges on both collector paths.
The only .text E8/E9 reference to the adapter is a call at 0x25de22e
with RDX pointing to +48 in the enclosing record. Writer byte +27
unequal to one jumps straight to collect_seq. Otherwise the field
appends 0xa8 and children, growing for one byte when full and eight
bytes when at most seven remain. Both branches select 0x22521f0.
Its FDE contains four calls back to 0x25ddf30 at 0x22522b3, 0x22522e9,
0x22523ed and 0x225241b. Both loops advance by 168. Together these
constrain a recursive collection of the same record. Order is inferred.

## Reproduce

From repository root with the offline Cargo cache, Rust and Cargo
1.95.0, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. Static only.

```sh
set -eu
d=research/work-items/RE-001-node115-function-owners/direct-children
bash "$d/build.sh" work/kneg negative
for out in work/kpa work/kpb; do
    bash "$d/build.sh" "$out"
    python3 -B "$d/replay.py" "$out" work/kneg > "$out/result"
    cmp "$out/result" "$d/offline.log"
done
```

## Implementation and comparison

Two builds use the tracker-bool-field lock and tif-option-field allocator.
Replay imports ELF readers from the sibling direct-amount packet. The
MIT Rust probe models the field with a 168-byte record and a three-field
projection. An earlier same-size L4 harness candidate encoded events.
The new adapter is unique on fixed bytes. Changing children to childrex
in the probe changes only +64, the last immediate byte. The first
control expected +62 before accounting for the movabs prefix and opcode.

| Function | Raw | Placed | PLT32 offsets | GOTPCREL offsets |
|---|---|---|---|---|
| children | 176/192 | 192/192 | 6, 83, 119, 170 | none |
| reserve | 130/142 | 142/142 | 96 | 19, 138 |

Both builds agree. Destination or slot minus field VA minus four is
the only placement. All 334 single low-bit flips fail. The reserve
body has 35 fixed-byte candidates. Both adapter calls select 0x231e050,
whose finish_grow call resolves to 0x231dc90. Slot 0x64df498 points to
handle_error at 0x141e264 via RELATIVE. Text offsets equal VA minus 4096.

The probe collector is 1873 bytes versus 844. No aligned credit there,
full parent comparison, transitive helper closure, CFI equivalence or
gate change. Next compare the two child serialization loops using the
full order projection and the registered collector's build context.
