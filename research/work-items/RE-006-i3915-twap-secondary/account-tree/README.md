# RE-006 #3915 · When does the TWAP account tree shrink?

Orderbook, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1c74dab3b361a1b7ed281eede6cecc998b58715a. MIT. Static only.

## Evidence

The earlier [demotion comparison](../demotion-thin/README.md) covers
order IDs inside an account. Here the keys are 20-byte users and the
values are 32-byte maps. All addresses are ELF VA, ends exclusive.

| Caller | Outer operation | Collector FDE |
|---|---|---|
| 0x5a11970 | entry 0x4dc6530 | 0x5b8cfe0..0x5b8d242 |
| 0x5a11b80 | entry 0x4dca730 | 0x5b731c0..0x5b73422 |
| 0x5a10560 | remove 0x4ddfdc0 | 0x5b7e600..0x5b7e862 |
| 0x5a10250 | remove 0x4dddf70 | 0x5b99360..0x5b995c2 |

Secondary entry +0x1d loads tag and count. NEG sets overflow only for
the high-bit-only tag. At +0x2d the unsigned count test 4883f8200f92c2
precedes lookup. Live removal instead loads count at +0x41 after its
tree call at +0x3c and combines the same test with tag equality.
Thus on removing the last order of one of 32 accounts, secondary
retains its tree until another entry lookup, live converts immediately.
An initial test incorrectly required secondary to stay large even for
one initial user. The pre-lookup test explains that failure. accounts.rs
checks every victim at 1, 31, 32, 33 and 65 accounts, a prior miss,
secondary-first selection, survivor order and payloads. Six tests pass.

## Implementation and comparison

Each collector calls 0x51df810..0x51dfbba at +0x126. The Rust build
with 16 units emits two symbols aliasing one 958-byte cursor. This
unequal extent is retained and excluded. With two units the surviving
Alt specialization matches the shared cursor. This is layout evidence,
without a joint exact caller build. The four collectors use 16 units.
Two clean builds per configuration give 3,162/3,378 bytes raw equal
and 3,378/3,378 after placing 60 compiler PC32, PLT32 and GOTPCREL
fields at observed destination minus four minus field VA. No masks.
Each byte flip and each destination shift by eight fails equality.
The 80-byte and four 84-byte FDEs match after CIE, PC and LSDA
placement, as does the CIE after personality placement. All 260
exception table bytes agree. comparison.json preserves compiler and
target bytes, raw differences, fields, branch bytes, calls and frames.

## Reproduce

From repository root with versions in offline.log. The pinned source
and map checks in ../cursor-layout/cursor.py apply. Rustc 1.95.0,
edition 2024, -O, ThinLTO, overflow checks, v0, save-temps and object
output. No Cargo or final link. Only independent test fixtures execute.

```sh
d=research/work-items/RE-006-i3915-twap-secondary
q=$d/account-tree
mkdir -p work
export PYTHONPATH=work/elf3915:$d/ring-call-closure:$d/removal-unwind:$d/demotion-thin:$d/cursor-layout
python3 -Bu "$q/accounts.py"
t=$(mktemp -d work/acct.XXXX); cp research/work-items/RE-006-node115-priority-range/crate/mymap.rs "$t"; cat $d/secondary.rs $q/accounts.rs >"$t/tests.rs"; rustc +1.95.0 --edition 2024 --test "$t/tests.rs" -o "$t/tests" && "$t/tests" --test-threads=1
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Use --write to regenerate comparison.json. Test duration may vary.
No registration or gate requested. Shared alloc bodies overlap existing
coverage. The 579-byte pruning bodies, drop glue, reserve, allocator,
dynamic implementations, vtables and whole ELF remain open here.
Next check the user ring search and shift shared by both indices.
