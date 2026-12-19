RE-001 #3914: PerpMeta read from a byte string (visit_seq over u8), assets
==========================================================================

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The captured node was only read, never executed. Lane l1-shared-p01 (part list by address
proximity); the owner table (RE-001-node115-function-owners) gives `component:assets`, rule own-type, PerpMeta.

Result
------

**3 new windows, 22,926 bytes.** All 21,538 bytes outside relocation fields agree; 21,594 bytes are
equal without filling any field. Each function states its own name (`struct PerpMeta with 5 elements`).
See [offline.log](offline.log).

| Start | Bytes | Function | Build that has it | Callees with the compiled body | Component |
| --- | ---: | --- | --- | --- | --- |
| `0x18039c0` | 1,336 | `PerpMeta` visitor `visit_seq` over a byte string | 2 and 12 codegen units | all 13 | assets |
| `0x1c3a7f0` | 10,745 | rmp-serde `any_inner` for the `PerpMeta` visitor | 2 codegen units | all | assets |
| `0x30e94a0` | 10,845 | rmp-serde `any_inner` for the `PerpMeta` visitor | 12 codegen units | all but 7 | assets |

The node has two copies of the `PerpMeta` reader: 0x1c3a7f0 calls the byte-string `visit_seq` 0x18039c0,
and 0x30e94a0 calls a second one, 0x2f88180 (1,485 B), which neither build reproduces. The 7 callees of
0x30e94a0 that differ are that `visit_seq` and six drops of `MarginTable` containers and of `PerpMeta`
(their bodies depend on the stand-in tier type, see below). The windows are the functions themselves;
the callee table in records.json says which call targets have the compiled body.

0x1c3a7f0 and 0x30e94a0 are on the vendored-crates part lists by address; the owner table gives
`component:assets` (own-type PerpMeta) for both, and they are registered under assets.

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

Inference: the `From` conversion and the tier type `MarginTierMem` are stand-ins. Their code is not
inside the three registered functions; the callees whose bodies depend on them are marked in
records.json, and the six of 0x30e94a0 differ.

Not done
--------

* `SpotInfo` (0x1803f00, 415 B, same family, owner assets): #115 inlines `SideMap<Token>`'s
  `visit_u8` (its expecting vtable 0x642cbf8 has one reference, at 0x1803f7b) and calls `Time`'s
  0x269f010 (at least 20 direct callers; callers.py lists the first 20). Builds with 2 and 4 codegen
  units give 501 B, 5, 6, 8, 10, 12 and 16 give 309 B, and 3 gives
  416 B, which inlines `Time`'s call and keeps `SideMap<Token>`'s, the opposite of #115. Not registered.
* 0x2f88180 (1,485 B), the second `PerpMeta` byte-string `visit_seq`: not reproduced.
* The in-memory tier type of `MarginTable` is a stand-in; the drops that depend on it differ.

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
