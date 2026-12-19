RE-001 #3914: PerpMeta read from a byte string (visit_seq over u8), assets
==========================================================================

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The captured node was only read, never executed. Lane l1-shared-p01 (part list by address
proximity); the owner table (RE-001-node115-function-owners) gives `component:assets`, rule own-type, PerpMeta.

Result
------

**1 new window, 0x18039c0..0x1803ef8, 1,336 bytes.** All 1,184 bytes outside relocation fields agree;
1,193 bytes are equal without filling any field. All 13 functions it refers to have the body of the
compiled function. The function states its own name (`struct PerpMeta with 5 elements`).
See [offline.log](offline.log).

| Start | Bytes | Struct | Builds | Component |
| --- | ---: | --- | --- | --- |
| `0x18039c0` | 1336 | `PerpMeta` | 2 and 12 codegen units | assets |

What changed against the harness of RE-001-node115-foundation-bytes-visit-seq-cgu
-------------------------------------------------------------------------------

Observation: #115 frees the rows of `marginTableIdToMarginTable` with a stride of 72 bytes
(`shl r15,3; lea rsi,[r15+r15*8]` at 0x1803dfd, after the VecDeque drop 0x24fb0a0). The earlier
harness stored `MarginTableSerde` (64-byte rows, `shl 6`), so its build differed in that size and in
register allocation (mnemonic ratio 0.91).

Change: the map value is the in-memory `MarginTable` (description, an `L1Map` of tiers, collateral
token: 24 + 32 + 8 bytes, plus the 4-byte key padded to 8), read through `#[serde(from =
"MarginTableSerde")]`, as in src/node115-risk-margin-table-serde. With that, the build has the same
1,336-byte code.

Inference: the `From` conversion and the tier type `MarginTierMem` are stand-ins. They are not part of
this function (only the row size and drop are) and are not claimed.

Not done
--------

* `SpotInfo` (0x1803f00, 415 B, same family, owner assets): #115 inlines `SideMap<Token>`'s
  `visit_u8` (its expecting vtable 0x642cbf8 has one reference, at 0x1803f7b) and calls `Time`'s
  0x269f010 (at least 20 direct callers; callers.py lists the first 20). Builds with 2 and 4 codegen
  units give 501 B, 5, 6, 8, 10, 12 and 16 give 309 B, and 3 gives
  416 B, which inlines `Time`'s call and keeps `SideMap<Token>`'s, the opposite of #115. Not registered.
* `PerpMeta`'s rmp-serde `any_inner` 0x1c3a7f0 (10,745 B, on the vendored-crates part lists): this
  build gives 10,845 B. Not compared here.

Reproduce
---------

```
bash build.sh WORK/u2 2
bash build.sh WORK/u12 12
python3 -B replay.py --write WORK/u2 WORK/u12
python3 -B replay.py
python3 -B register.py
python3 -B -m unittest tests/test_bytes_visit_seq_perpmeta_115.py
```

Toolchain: rustc 1.95.0, release profile of the harness (opt-level 3, thin LTO, overflow checks),
`-Csymbol-mangling-version=v0`, nothing linked. The matcher fills relocation fields from #115 only
to resolve and compare their targets (strings by content, functions by compiled body); the bytes
outside those fields are compared as they are.
