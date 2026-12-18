# RE-001 #3906 · How are the two maps released on a failed first drop?

Foundation, rust-core dependency. Linux x86-64 node #115 only,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 3dcd92693b. Static ELF reads and compilation only.

## Evidence

ELF virtual addresses in .text, exclusive FDE ends. Subtract 0x1000
for file offsets. The table names the first and second map offsets
from the drop argument and the byte strides of their deque elements.

| Range | Map offsets | Strides | Direct E8 sites | Raw | Outside relocations |
|---|---|---|---|---|---|
| 0x22fc4b0..0x22fc5a8 | 8, 40 | 96, 96 | 0x2687cbd, 0x2687d1c, 0x268b81d, 0x268b88c | 224/248 | 220/220 |
| 0x23074c0..0x230762a | 8, 40 | 104, 96 | 0x29318bd, 0x293190d | 336/362 | 334/334 |
| 0x23043d0..0x230453a | 0, 32 | 104, 96 | 0x23066bd, 0x230671d | 337/362 | 334/334 |

Only 0x23074c0 enters the registry here. Commit 5d9d84b7d6 already
registered 0x22fc4b0 under ABCI with the identical 248-byte compiled
body SHA-256 dc14653d20cce98dfe665f25df110c294080f319060df814d69a4e79712c9506.
It remains a witness for this independent model. The last row is an existing registration (node115-rsc-23043d0) used as
a boundary control. No caller or helper is registered here. The first
row resolves the 248 versus 264 failure in the [quorum study](../RE-001-foundation-quorum-drop/).
That study binds the four calls to the second pair symbol in vector
readers at 0x2687a60 and 0x268b5a0. This probe checks the E8s again.
It also reproduces the full vector drops at 0x2931890 and 0x2306690
outside their relocation fields. Both normal and exceptional call
relocations name the corresponding compiled element drop. At 0x23066a6
the pointer starts 32 bytes into each 96-byte row. The other vector
has 104-byte rows and passes the row base. This distinguishes the
two 362-byte bodies even though they call the same helpers.

At 0x22fc4be the capacity is copied then negated. JO at 0x22fc4c4
selects tree storage on the high-bit-only sentinel, JAE skips an empty
deque. Otherwise capacity times 96 reaches the sized free. The first
tree drops at 0x2478910. At 0x23074e2 IMUL instead scales capacity
by 104 and the first tree drains via 0x24444f0. In each case the second
tree drains via 0x2448aa0. On unwind the code adds the second offset
and calls 0x22fdf30. This 171-byte L1Map drop also compares equal
outside both relocations, which resolve to 0x64df4a0 and 0x2448aa0.
Substituting 0x26aa660 from the other pair passes a masked comparison
but fails this edge check.

## Implementation and comparison

[pairs.rs](pairs.rs) instantiates the repository's node115-base L1Map
with representative keys of 20 and 32 bytes and a 72-byte value.
Record models a leading word and trailing digest. Names, individual key
and value identities, and payload contents are inferred. The observed
strides and offsets do not uniquely recover those fields. Taking drop
addresses and walking trees controls which helpers are emitted.

Two independent builds agree byte for byte on both objects. With
LLVM rotation-max-header-size=5 the compiled drops have one call site
per inlined tree drain loop. Raising only that threshold to 6 yields
411, 395 and 395 bytes in table order. The 395-byte bodies include a
separate initial drain call before the loop. This is a reproducible
code-generation condition. Original build flags remain unknown.

[census.json](census.json) records every four-byte PLT32 (4) and
GOTPCREL (9) displacement, addend -4. Only these four-byte ranges are
excluded from byte equality. The verifier checks each target destination
and consistent symbol binding, including the RELATIVE slots for sized
free and panic cleanup and the PLT slot for _Unwind_Resume. FDE CFI
instructions and full 32/36-byte LSDA sections agree. The first two
drops are relocation-qualified, zero raw-equal, 560/610 raw bytes
and 554/554 outside the 14 fields. The verifier rejects all 4,880
one-bit mutations across these bodies, length changes by one, shifted
starts and redirected cleanup. The control adds 2,896 mutations.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12.3 and pyelftools
0.33. Run from repository root with cached locked dependencies. Use
two fresh relative directories. [build.sh](build.sh) builds only
tikv-jemallocator 0.6.0 and its prerequisites from the RE-008 vote
tracker lock before compiling the independent library objects.

```sh
d=research/work-items/RE-001-foundation-map-pairs
bash "$d/build.sh" work/ra10 work/rb10
python3 -B "$d/census.py" work/ra10 work/rb10 >work/pairs.log
cmp "$d/offline.log" work/pairs.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
for bounds in "0x22fc4b0 0x22fc5a8" "0x23074c0 0x230762a" "0x23043d0 0x230453a"; do
    set -- $bounds
    objdump -d -Mintel --start-address="$1" --stop-address="$2" artifacts/node/115/hl-node
done
objdump -dr -Mintel work/ra10/pairs6.o
```

Append `--write` to the census command to regenerate the compact
binary and JSON. On a base without the new row, use
`python3 -B "$d/register.py"` and `make catalogue`.

## Tree helper comparisons

A second profile in build.sh compiles the same source with two codegen
units, ThinLTO, the tree walk entry point and default loop rotation.
The three helpers in CGU 0 independently reproduce the target bodies.
The caller comparisons above use the library profile. This does not
establish a single build that produces both sides of the calls.

| Destination | ThinLTO symbol role | Raw | Outside relocations |
|---|---|---|---|
| 0x2478910..0x2478c5d | BTreeMap<Address, Signature> drop | 821/845 | 821/821 |
| 0x24444f0..0x244489a | Validator dying_next | 906/938 | 906/906 |
| 0x2448aa0..0x2448e4a | CValidator dying_next | 906/938 | 906/906 |

All three are already registered elsewhere and add no coverage here.
The two CGU 0 objects agree by SHA-256. All 22 displacements resolve
to the checked GOT slots or Location records. PC32 references with
addend -4 select navigate.rs at line 600 column 48 (0x642fba8) and
line 198 column 39 (0x642fc20). Their absolute filename relocations
bind the same 95-byte rustc source path at 0x43a956. The unwrap_failed
slot at 0x64df830 resolves to 0x1680c10. All three LSDAs match. At
0x24444f0 the object adds four DW_CFA_nop bytes after the target CFI
program. The other two CFI sequences match byte for byte.

## Results and limitations

[Offline output](offline.log) includes the negative builds. In the library profile the first
tree helper at 0x2478910 is 845 bytes in both files but differs at
18 positions outside relocations. At +0x43 the compiler schedules
the zero move before the register copy, reversing their target order.
Both library dying_next helpers have 922 bytes against 938 on target.
No identity claim for the remaining vector operands, CIE,
personality, linked data or the surrounding ELF. No vtable edge was
observed in the three drops. No gate change. Next test whether one CGU partition
can emit both the caller and tree variants in the same link.
