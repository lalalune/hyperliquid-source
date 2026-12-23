# RE-006 #3915 · TWAP account ring removal

Orderbook, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1d6d072aefb40c781609c0cf4f72f0677d7d8ed4. MIT. Static only.

## Evidence

The parent left the occupied removals compared outside fields only.
The previous ring-call-closure covers inner u64 keys. Here both
20-byte user indices reach one search and one wrapped shift.
ELF VAs and exclusive FDE ends follow.

| Function | Extent | Raw | Placed |
|---|---|---:|---:|
| User search | 0x57f4ac0..0x57f4c87 | 440 | 455 |
| Wrapped copy | 0x580c610..0x580c846 | 539 | 566 |
| Occupied removal | 0x4da8570..0x4da869e | 284 | 302 |
| Occupied removal | 0x4da8440..0x4da856e | 284 | 302 |

[comparison.json](comparison.json) records the twelve direct calls,
frames, source and target bytes, raw differences, aliases and all ELF
fields. The live take and prune pairs at 0x5a10560/0x4ddfdc0 and
0x5a10250/0x4dddf70 use search at +0x170 and +0xba, with shift at
prune +0x1ac. Secondary entry at 0x4dc6530 and 0x4dca730 searches at
+0xf4. Each occupied removal at secondary +0x128 calls shift at +0xc5.
The compiler emits distinct entry and remove searches matching the
same target. get_mut aliases remove. Both wrap_copy symbols share a
section. Count each target only once.

At 0x4da85f0 the suffix count is length plus bitwise complement of
index. 4c39c0731d branches on suffix >= index to the head increment
and store at +16. Thus ties move the prefix. The live branch at
0x4ddfedb uses 4d39c8736c. rings.rs checks the observable slice split,
surviving user order and nested payloads after both removals for all
120 choices of seven or eight users, eight heads and each victim.
Each fixture starts with a last-byte miss. Keys cross 0x7f/0x80.

## Implementation and comparison

Two clean builds give 1,547/1,625 raw and 1,625/1,625 after placement.
No masks. The 24 PC32, PLT32 and GOTPCREL fields use destination
minus four minus field VA. Each byte flip and each destination shift
by eight breaks equality. Five memcmp and nine memmove references
resolve to GLOB_DAT slots 0x64dfb50 and 0x64df568. The 20 bytes at
0x9171b6 match the Rust message. The expectation failure slot 0x64df770
is RELATIVE to 0x1680bd0. The target Location at 0x649cc20 references
base/src/l1_map/entry.rs at 210/39 via 0x4402cd. The local mymap.rs
record is 175/57. This data mismatch remains open.

## Reproduce

From repository root using the pinned source checks and flags of
account-tree with 16 codegen units only. Rustc 1.95.0, edition 2024,
-O, ThinLTO, overflow checks, v0, save-temps and object output.
No final link or Cargo. Versions in offline.log. Only host tests run.

```sh
d=research/work-items/RE-006-i3915-twap-secondary
q=$d/account-tree
mkdir -p work
export PYTHONPATH=work/elf3915:$d/ring-call-closure:$d/removal-unwind:$d/demotion-thin:$d/cursor-layout
u=$d/account-ring
export PYTHONPATH=$PYTHONPATH:$q
python3 -Bu "$u/rings.py"
t=$(mktemp -d work/acct.XXXX); cp research/work-items/RE-006-node115-priority-range/crate/mymap.rs "$t"; cat $d/secondary.rs $u/rings.rs >"$t/tests.rs"; rustc +1.95.0 --edition 2024 --test "$t/tests.rs" -o "$t/tests" && "$t/tests" --test-threads=1
(cd "$u" && sha256sum -c MANIFEST.sha256)
```

Use --write to regenerate comparison.json. Six tests pass in tests.log.
No registration or gate requested. No unwind comparison here, dynamic
implementation, vtable or whole ELF identity. Next compare the tree
remove_kv calls at 0x51f4fe0 and 0x51f50f0.
