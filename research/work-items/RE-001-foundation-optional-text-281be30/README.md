# RE-001 #3906 foundation — optional text in three L1Map sequence visitors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison at reference 0c6e1315a4. What explains the signed
branch on the second capacity in 48-byte rows? The foundation owner
evidence lists these as duplicate-key map readers. The three functions
below consume buffered serde Content and use two error types.

| ELF VA range, end exclusive | FDE | Call site | Error model | Raw equal | Equal outside fields |
|---|---|---|---|---:|---:|
| 0x281be30..0x281c0d6 | 0x114c7fc | 0x1fdb6c5 | serde_json | 625/678 | 622/622 |
| 0x2818590..0x2818838 | 0x114c1c0 | 0x1fda3a6 | rmp_serde | 625/680 | 624/624 |
| 0x2821c50..0x2821ef6 | 0x114d378 | 0x1fbd6f5 | serde_json | 624/678 | 622/622 |

Three complete .text FDEs selected, zero raw matches, three relocation-qualified,
zero unmatched. No helper or acceptance gate credit. Each visitor counts once.

## Observations

In all three bodies the element count comes from a pointer difference divided
by 32. The preallocation cap is 0x5555 rows (1 MiB divided by 48, rounded
down). Each growth slot (0x64e6670 or 0x64e6528) resolves to 0x43bc3d0, which puts 8 and
48 into r8d and r9d at +0x26. A zero hint skips the allocation. The two
error paths use the 13 bytes at 0x5f7454 and call 0x2e322d0 or 0x18bdb30
on duplicate key. The first two visitors call 0x2da67e0 after collecting rows. The third calls 0x2dacee0.

On an element error the loop checks the first capacity for zero. For
the second it uses `48 85 f6 7e dc` at +0x1bf. The signed branch skips
the free for negative or zero capacities. The vector destructor at
0x277d7d0 does this at +0x52 as well. The single row destructor
0x277c0d0 loads the second capacity at +0x18, negates a copy, then skips
the free on overflow or no carry. These guards agree for INT64_MIN,
zero and positive capacities. They differ for -1.

The JSON path reaches 0x21eff90, which calls 0x211eb80 for the key and
0x2009c20 for the second element. The latter handles Content tags
16, 17 and 18 specially. Tags 16 and 18 store INT64_MIN. For 17 it
unwraps the inner buffer and calls 0x211eb80. The ordinary path calls
that same reader directly. The MessagePack path via 0x21edbb0 uses
0x2121af0 and 0x200cd60 analogously. Its absent case writes the sentinel
at output +8 with byte 9 at +0. See the instruction bytes, direct calls
and slot resolutions in offline.log.

## Inference and controls

These observations support a string-like key with an optional string-like
value. rows.rs models the second field as three words, retaining ownership
of the decoded byte vector or marking absence with isize::MIN. Only a
positive capacity owns an allocation. This layout witness uses the
repository L1Map visitor and serde ContentDeserializer. It does not
establish the nominal types, exact wire schema or semantics for malformed
internal representations. In particular the model never constructs -1.

Using String for both columns produces the same lengths and changes
exactly one object byte in each visitor relative to the Key/String control, JE instead of JLE at +0x1c2.
The ordinary Option<String> control produces 661 and 685 bytes. Both
controls are saved in census.json. The comparator rejects a one-byte
shift, shortening and extension and a low-bit flip at each of the 2,036
positions including the displacement fields.

## Separating the JSON instances

The two JSON visitors have equal unlinked bytes. Their destinations differ
at relocation indices 2, 3 and 6. The dispatch checks in census.py use
signed offsets from four table bases. Reader bases are 0x5f94e0 (JSON)
and 0x5f9318 (MessagePack). Writer and destructor bases are 0x7d7904
and 0x5cf618, as in RE-005-i3912-shared-vote-keys and
RE-001-foundation-vote-pair. The three reader arms return tags 120,
122 and 129 on success, consistent with the 20-slot adjustment.

| Slot | Writer key VA | JSON arm | MessagePack arm | Drop arm |
|---|---|---|---|---|
| 100 | ggg 0x7da344 | 0x2876a05 | 0x287490b | 0x1db1d82 |
| 102 | iii 0x7da34a | 0x2874fbf | 0x2872fd2 | 0x1db1c5f |
| 109 | ppp 0x7da35f | 0x2874c4a | 0x2872c68 | 0x1db1c5f |

The ggg JSON arm goes through 0x21cd180, 0x2125180 and 0x1fdb610 to
0x281be30. Its MessagePack arm goes through 0x21ce6c0, 0x21266c0 and
0x1fda320 to 0x2818590. Both iii and ppp go through 0x21ce520,
0x2123110 and 0x1fbd640 to **one** JSON visitor at 0x2821c50.
Their MessagePack paths both reach 0x27f8dd0 outside this lane.
Only its call to 0x2dacee0 is used as corroboration.

Following the sharing pattern of src/node115-alt-trading-action-deserialize/src/vote_global.rs,
rows.rs instantiates two distinct key wrappers in the same build.
The Coin visitor has its own STT_FUNC and its own tuple, growth and
constructor symbols. The set of changed object references is exactly
the set of changed target fields. Both builds coalesce the drop
references. Swapping the two destination lists fails both comparisons.
The growth slots resolve alike. Both tuple readers (0x21eff90 and
0x21ed800) call 0x2009c20. The constructors reach distinct builders
0x23a5680 and 0x23b07e0. The grouping is observable, while Coin and
Key are layout hypotheses. No original type spelling is asserted.

## Comparison and open work

The comparison uses the full post-ThinLTO STT_FUNC sections in two
fresh builds. bodies.bin concatenates the compiled text in table order.
Only 14 actual four-byte PC32, PLT32 or GOTPCREL fields per body with
addend -4 are excluded. census.py checks decoded operand offsets,
symbols, destinations, RELATIVE slots, duplicate-key bytes, the
_Unwind_Resume PLT binding, CIE personality, FDE instructions and
all three 28-byte LSDAs. CFI comparison omits link fields and permits
trailing zero alignment. census.json preserves raw hashes, references,
offsets, destinations, unwind records and helper differences.

Growth, vector destruction and both custom error helpers agree outside
their own relocation fields. Their recursive dependencies and unwind
remain open. Compiled vs target lengths are 1108 vs 936 and 1206 vs 1207
for next_element_seed, 475 vs 435 for the constructor and 48 vs 53
for row destruction. Vtables, full data identity, placement and whole
ELF identity remain open. Next isolate the 40-byte constructor length gap for both key models.

## Reproduction

From the repository root on Linux x86-64 with assertions enabled.
build.sh uses the locked RE-001-node115-foundation-l1-map-serde-visitors
harness, its vendored dependencies and allocator, replacing the probe
module with rows.rs. The release profile uses ThinLTO, 64 codegen units,
opt-level 3 and overflow checks. Cargo runs offline with rustc 1.95.0
and a no-op linker. No probe or captured executable runs. The comparison
adapts RE-001-foundation-state-maps-2d7ac80 and the L1Map composite rows
checker. Tool versions are in offline.log.

```sh
p=research/work-items/RE-001-foundation-optional-text-281be30
bash "$p/build.sh" work/optional-a
bash "$p/build.sh" work/optional-b
python3 -B "$p/census.py" work/optional-{a,b} >work/optional.log
cmp "$p/offline.log" work/optional.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
for r in 2821c50:2821ef6 281be30:281c0d6 2818590:2818838 2009c20:2009d21 200cd60:200ce58 277c0d0:277c105 277d7d0:277d860; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} artifacts/node/115/hl-node
done
```

For initial generation append --write to the census and registration
commands, then run make catalogue.
