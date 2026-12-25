# RE-006 #3915: 174 single-method vtables of orderbook types (`dyn Expected`, `dyn Debug`), compared with compiled ones

- Component: `orderbook` (134 windows), `foundation` (27, library), `assets` (5) and `action-wire` (1 window, by the owner of its slot function; two `&Oid` Debug
  vtables 0x64a17b0 / 0x64a3698 followed their slot 0x5941a80, now registered under orderbook). Target:
  Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are
  ELF virtual addresses.
- Claim status: observation for every byte, relocation and body compared below. Inference for the type names, which
  come from the `expecting` strings and the Debug texts. Registers 167 `.data.rel.ro` data windows (5,344 bytes): 43
  landed in 365b54f990, 7 `Side` windows in 5ce1da6ff6, 20 `&T` and `OrderDescription` windows in the previous
  revision, and 17 vtables with a drop slot (`OrderCore` x10, `Relationships` x7) on 2026-12-19, and 1 `OpenOrderTracker` `Expected` vtable (0x6425950,
  slot 0x2d4a7d0) on 2026-12-22, after the data inventory was regenerated from the larger ownership inventory
  (255 -> 313 vtables in `data.tsv`), and 32 `Expected` vtables of zero-sized visitors on 2026-12-22 (run 10 of the
  orderbook lead: 9 more `visitor!` types in the crate, `Half`, `Trigger`, `OrderBuilderInfo`, `TwapTracker`, `Cancel`,
  `TriggerWireSerde`, `TwapTriggerWire`, `TwapDetailsWire`, `CancelByCloid`; ours.elf rebuilt, same sha256 twice,
  [rebuild.log](rebuild.log)), and 3 `Expected` vtables of `UserData` (0x6424e50) and `PerpData` (0x6426fb0, 0x6481fc0) in
  run 11 (2026-12-22), after their slot windows moved from risk to orderbook (the open order tracker value types; see the
  ownership inventory README), and 2 `Expected` vtables of `struct Level` (0x6425330, 0x6425f90, slot
  0x2420630) in run 12 (2026-12-23), new in the regenerated data inventory (328 -> 336 vtables in `data.tsv`). In run 12 (2026-12-23) the 25 pairs whose slot function belongs to another owner are registered too, each under
  the owner of its slot window (the rule this packet already used for action-wire) and with that window's `dependency`
  tag: `assets` 5 (`SideMap` x4, `Spot`; first-party, no tag) and `foundation` 20 (library code: `Vec<Oid>` x6 `rust-alloc`,
  `Option<Oid>` x6 and `Option<OrderBuilderInfo>` x7 `rust-core`, `&Tpsl` x1 `vendored-crates` as its slot window says).
  None of them is orderbook first-party credit. 7 pairs stay unregistered because another lane registered the same
  extents first (`ELSEWHERE` in vtables.py): the 6 `&Option<Oid>` vtables (node115-core-ref-debug-vtable-<address>) and
  `&Vec<SubBuilder>` 0x64b6c60 (node115-l1-shared-builder-64b6c60). Also in run 12: 6 `Expected` vtables of
  `struct TwapState` (0x6424eb0, 0x6425550 slot 0x2d4a2a0; 0x647f760, 0x64817a0 slot 0x38dbba0) and `struct OrderCore`
  (0x6425270, 0x6425ff0, slot 0x25eb740), after 2 more `visitor!` types in the crate (ours.elf rebuilt as
  2c823da9..., same sha256 twice, [rebuild.log](rebuild.log)). Run 14 (2026-12-23): 7 `<Option<Cloid> as Debug>` vtables
  (0x642db20, 0x642ffb0, 0x64337c8, 0x6452c68, 0x64a1cd8, 0x64a3ab8, 0x64ba8c8; size 17, align 1), `foundation`, see
  "Option<Cloid>" below; ours.elf rebuilt as 294b124b..., same sha256 twice. No code window and
  no gate changes.
- **Correction.** The ours.elf committed with 365b54f990 and 5ce1da6ff6 was built by rustc 1.97.1 (its `.comment`
  says so), although this README said 1.95.0. It is now rebuilt with rustc 1.95.0 (the repository toolchain), and all
  50 earlier windows still pair; a test now checks the `.comment`.

## Question

The [data inventory](../RE-006-i3915-orderbook-data-inventory/README.md) found 336 vtables used by orderbook functions (255 before its 2026-12-22 regeneration)
and no `.data.rel.ro` item compared. Can a family of them be compared with vtables rustc emits from source?

## Result: 209 vtables equal

[vtables.py](vtables.py) reads every single-method vtable of ours.elf whose slot is an `Expected::fmt` or
`Debug::fmt` of the [crate](crate/src/main.rs), and every vtable of `data.tsv` with a null drop word and one method.
It pairs a node vtable with a rebuilt one only when the 32 bytes are equal and the slot bodies have the same length,
the same masked fields (rip-relative displacements and the rel32 of calls and jumps that leave the body), equal bytes
outside them, the same number of outside calls, and the same loaded texts (read with the length in `edx`; a table
indexed by `movsxd` is compared as its function-relative jump targets instead). The families that pair:

- 44 `dyn serde::de::Expected` vtables of 14 orderbook visitor types: `[null, 0, 1, <V as Expected>::fmt]`, a
  25-byte method that is the inlined `Formatter::write_str` of the literal.
- 7 `dyn Debug` vtables of `derive(Debug) enum Side { Bid, Ask }`: `[null, 1, 1, <Side as Debug>::fmt]`, 42 bytes.
- 7 `dyn Debug` vtables of `enum OrderDescription` (11 variants, `TwapSlice(TwapId)`): `[null, 16, 8, fmt]`,
  582 bytes with a jump table and two calls of `<&TwapId as Debug>::fmt`.
- 13 `dyn Debug` vtables of references, `[null, 8, 8, <&T as Debug>::fmt]` with `T::fmt` inlined: `&Oid` x5
  (296 bytes, two calls of `<&u64 as Debug>::fmt`), `&LevelSummary` x4 and `&PriorityKey` x2 (221 bytes),
  `&Trigger` x2 (253 bytes). Two of the `&Oid` vtables point to 0x5941a80, an `action-wire` window, and are
  registered under `action-wire`.
- 1 `&Tpsl` vtable (0x6430090, 45-byte slot 0x241f3e0 loading `Tp`/`Sl`). Its slot is registered as
  `node115-i3912-traits-241f3e0` (`foundation`, labelled as a vendored generic). Not registered here; the label of that
  slot window looks wrong (lead for its owner).

- 17 `dyn Debug` vtables with a drop slot, `[drop_in_place::<T>, size, 8, <T as Debug>::fmt]`: `OrderCore` x10
  (`[drop, 184, 8, fmt]`, 62-byte drop, 636-byte fmt) and `Relationships` x7 (`[drop, 56, 8, fmt]`, 26-byte drop,
  253-byte fmt). The derived `Debug` of a containing struct coerces each field but the last to `&dyn Debug`, so the
  vtable carries the field type's drop glue. The rebuilt drop glue has the #115 length only with the jemalloc-shaped
  global allocator (sized `_rjem_sdallocx` through the GOT); with the system allocator it is 45 and 18 bytes.
  One `Relationships` vtable (0x64ba888) is registered under `action-wire`, the owner of its slot window.
- 26 generic vtables pair as well (`Vec<Oid>` x6, `Option<Oid>` x6, `Option<OrderBuilderInfo>` x7, `&Option<Oid>` x6,
  `&Tpsl` x1); they are recorded and not registered (see Registration).

`Option<Oid>` and `Option<Sz>` have equal code apart from the callee `<&Oid as Debug>::fmt` or `<&Sz as Debug>::fmt`,
so a pair also needs each outside callee equal outside its masked fields and loading the same texts (`Oid` against
`Sz`). Where two rebuilt types still fit one node vtable, the pair is kept only for the type whose referenced crate
vtables (leas of a vtable whose slot is a crate function) load equal texts; `referenced_vtables_texts_equal` in
records.json records this check for every pair. It is false for the `OrderCore`, `&LevelSummary` and `&Trigger` rows,
where the node field vtables point to slot bodies that differ from the rebuilt ones; it was not needed to choose
their type.

For every one of the 174 (see [offline.log](offline.log) and [records.json](records.json)):

- the 32 node bytes equal the 32 bytes of the rebuilt vtable in [ours.elf](ours.elf);
- the only dynamic relocation in the node extent is `R_X86_64_RELATIVE` at offset 24, and so is the only one in the
  rebuilt extent;
- its node addend is the slot function, whose bytes equal the rebuilt method outside the masked fields;
- for the 17 vtables with a drop slot, the relocations are at offsets 0 and 24 in both, and the node drop function
  equals the rebuilt `drop_in_place::<T>` outside its masked fields (rip-relative displacements and outside call/jmp
  rel32), read for the rebuilt length;
- every outside callee of the slot (`fmt_callees`) equals the rebuilt callee outside its own masked fields, read
  for the rebuilt callee's length (one level deep: `<&TwapId as Debug>::fmt` 0x2d49350 / 0x5a2e210 and
  `<&u64 as Debug>::fmt` 0x24a6610 / 0x5615db0).

The slot functions were already registered as code windows by other packets; the `slot_window` field names each.

## Registration

[fp-orderbook-expected-vtables.json](../../data-windows/fp-orderbook-expected-vtables.json) registers one data window
per vtable (32 bytes, `.data.rel.ro`). The source excerpt is the rebuilt vtable in [vtables.bin](vtables.bin) (the
49 single-method vtables of ours.elf, 32 bytes each, in address order). The relocation fields are the recorded RELATIVE
entries (one, or two with a drop slot), which `tools/byte_progress.py` checks against #115's `.rela.dyn`. The registry
loads them as relocation-qualified, with 24 or 16 non-relocation bytes each (raw-equal, since the relocation words are
zero in the file). Each window takes the component of the registered window of its method slot (`slot_window` in
records.json); only `orderbook` and `action-wire` slots are registered here, and a vtable whose slot has no registered
window is not registered. The drop slots of the 17 drop vtables are registered `foundation` windows
(`drop_window`); the vtable follows the method, as for the others. That
covers the nine wire-type vtables too (`OrderWireSerde`, `ModifyWire`, `TwapWireSerde`): if those slot functions are
moved to another component, these windows should move with them.

## Build

rustc 1.95.0, the jemalloc-shaped `GlobalAlloc` shim of
[RE-006-node115-orderbook-fde-rebuild/lib_jem.rs](../RE-006-node115-orderbook-fde-rebuild/lib_jem.rs) (the `_rjem_*`
symbols stay undefined: the bin links with `--unresolved-symbols=ignore-all` and is never run), `serde_core` 1.0.229 (locked, see [Cargo.lock](crate/Cargo.lock)), `opt-level = 3`, 16 codegen units,
`lto = "thin"`, the default linker. [crate/.cargo/config.toml](crate/.cargo/config.toml) selects v0 symbol mangling so
that `<&T as Debug>::fmt` symbols name their type; it changes symbol names only. Without ThinLTO the method calls
`Formatter::write_str` out of line (21 bytes instead of 25): observed in the first revision, whose build was rustc
1.97.1, and not repeated with 1.95.0. A build of the same crate from another
directory gives a byte-identical ours.elf ([rebuild.log](rebuild.log)).

## Option<Cloid> (run 14)

Observation: the 4 open size-17, align-1 vtables of run 13 and 3 more that pair now have a core `Option<T>::fmt` slot
(343 bytes) whose two direct calls go to 0x26a0770, the registered `&Cloid::fmt` window. Its field formatter 0x292c5d0
is `write!(f, "{:#x}", ..)` (one `core::fmt::write` call through the GOT), and `cmp byte [rdi], 1; inc rdi` puts the
payload at offset 1. Inference: `Cloid` wraps a 16-byte, align-1 hash with a fixed-hash style `Debug`, so the crate now
has `OrderCore::cloid: Option<Cloid>` with `Cloid(pub H128)` and `H128([u8; 16])` in a separate path crate
([crate/hash128](crate/hash128/src/lib.rs)). This disagrees with the `Cloid(pub u128)` model of
RE-006-node115-stream-e1-thinlto-byte-matches (`u128` has align 16, so `Option<Cloid>` would be 32 bytes); that
model's `&Cloid::fmt` body is the same code either way. Negative result, kept in this revision's history: with `H128` in
the main crate the slot body is 325 bytes, because LLVM proves that the callee only reads the `Formatter` and
devirtualizes the PadAdapter `write_str` of the pretty branch; codegen-units 1, 4 and 256 and overflow-checks give the
same 325 bytes. With `H128` in its own crate the body is 343 bytes and pairs. The 3 slot windows 0x5100700,
0x51f7830 and 0x5aa8320 are tagged `vendored-crates` by their lane (action-wire-i3912-traits-clone-debug.json),
although the body is core's `Option<T>::fmt`; these vtables copy that tag (the rule of this packet), the other 4 are
`rust-core`.

## VecDeque (run 15)

Observation: three open size-32, align-8 vtables with a drop slot, `[drop, 32, 8, fmt]`, have as method the registered
`<VecDeque<T> as Debug>::fmt` windows of RE-010-i3912-vecdeque-debug: 0x642fdf8 (slot 0x24e9ec0, `T = Oid`, drop
0x243a4d0), 0x642fd78 (slot 0x24e9fc0, drop 0x2428910) and 0x64a38b8 (slot 0x582bdf0, drop 0x51af0d0), both with
`T = PriorityDequeEntry`. The node's `<&PriorityDequeEntry as Debug>::fmt` (0x241e8d0) writes `time` from offset
0x10 through the vtable 0x642fed0 (size 12, align 4; slot 0x243c1b0 `base::Time::fmt`) and `key` from offset 0 through
0x642fef0, so the crate has `PriorityDequeEntry { time: EntryTime, key: PriorityKey }` with `EntryTime([u32; 3])` as a
layout stand-in for the 12-byte time (its hand-written Debug is not rebuilt; only its size and alignment reach these
vtables). The owners of the deques are not identified: `Deques` in the crate only produces the two `&dyn Debug`
coercions. ours.elf rebuilt as 39157a7b..., same sha256 twice ([rebuild.log](rebuild.log)); the drop slots compare
equal outside relocations (25 bytes each). All three are registered under `orderbook` (the component of their slot
windows) with `dependency` `rust-std` (the slot windows' tag): library code, not first-party credit. Unknown/lead: the
drop windows 0x2428910 and 0x51af0d0 are registered as `node115-fde-twin-*` with the label "Consensus ownership hashes
(0x5958390)", which does not name them; by this pairing they are `drop_in_place::<VecDeque<PriorityDequeEntry>>`.

A fourth `VecDeque<Oid>` vtable, 0x64b6be0 (slot 0x582bcf0, drop 0x5958370), is not in the data inventory because no
orderbook function loads it. [leascan.py](leascan.py) ([leascan.log](leascan.log)) finds its only two rip-relative `lea` references, at 0x594108e and
0x59418be, inside the registered `exchange` windows 0x5941020 and 0x5941850 (`exchange_user_state_ref_fmt`). Those
bodies write `UserState` with the fields `book_order_keys` (vtable 0x64b6bc0, size 24, slot 0x5431bd0, a BTreeSet Debug),
`reduce_only_oids` (0x64b6be0) and `untriggered_orders` (0x64b6c20, an `&L1Map` Debug): inference, `reduce_only_oids` is
a `VecDeque<Oid>`. vtables.py lists it in `EXTRA` and pairs it like the others; it is registered under `orderbook`
(`rust-std`), the owner of its slot window. Unknown: whether `UserState` itself is orderbook or exchange code.

## Option<BookOrderKey> and Option<PriorityRate> (run 16)

Nine open single-method vtables of the data inventory have a 344-byte `<Option<T> as Debug>::fmt` slot (registered
`foundation` windows, `rust-core`) whose only outside call is a 296-byte `<&T as Debug>::fmt`. That callee writes the
tuple-struct name (the text passed with its length in `edx`) and one field through a core integer Debug:

| T (from the callee text) | field (callee of the callee) | vtable size, align | vtables |
|---|---|---|---|
| `BookOrderKey` (callee 0x241ec10) | `&u64` (0x24a6610) | 16, 8 | 0x642d9a0, 0x642fd38, 0x6433628, 0x64a1b38, 0x64a3878 |
| `PriorityRate` (callee 0x241ea90) | `&u32` (0x24a69a0) | 8, 4 | 0x642d9e0, 0x6433688, 0x64a1b98, 0x64a3998 |

The crate now has `#[derive(Debug)] pub struct BookOrderKey(pub u64)` and `pub struct PriorityRate(pub u32)`, reached
as `&dyn Debug` of `Option<_>` fields (`Keys`, `debug_keys`). Rebuilt, the Option fmt is 344 bytes and the `&T` fmt
296 bytes, and all nine pair (slot, callee bytes outside relocation fields and texts equal). They are registered under
the slot owner `foundation` with the slot `rust-core` tag: library code, not orderbook credit. ours.elf rebuilt as
ea07d5a5..., the same sha256 as a fresh copy ([rebuild.log](rebuild.log)). The names come from texts in the binary;
the field widths are inferred from the size/align words and the integer Debug callees. Still open in the same
family: `Option<T>` with an assets `&Sz` callee (0x2320b00, 0x2320850, 0x2453d00, 0x2453ba0 and copies), which would
need the hand-written Sz Debug body of the assets lane in the crate.

## Market quantity Px and Sz Debug vtables (run 17)

26 open single-method vtables of the data inventory (size 8, align 8, null drop) have slots that the assets lane
matched in [RE-001-node115-market-quantity-debug](../RE-001-node115-market-quantity-debug/README.md): the 196-byte
direct `Px<M>` / `Sz<M>` Debug bodies and the 199-byte `&Px<M>` reference bodies, with copies. The crate now holds
that packet's `qty.rs` types in a module `mkt` (MIT, copied), reached as `&dyn Debug` of the four quantities and of
`&Px<M>` (`debug_qtys`, `debug_px_refs`). The Spot and Perp bodies have equal code and differ only in the `&str`
object (`"Spot"` or `"Perp"`, from `M::NAME`) they address, so for these rows vtables.py also compares the texts
of the `&str` objects the slot body addresses (`referenced_str_texts_equal`). All 26 pair: 2 `Px`, 10 `Sz` and 14
`&Px` vtables, registered under the slot owner `assets` (first-party, no dependency tag): assets credit, not
orderbook. ours.elf rebuilt as 6cb2ed1c..., the same sha256 as a fresh copy ([rebuild.log](rebuild.log)). Note for the
assets lane: the 199-byte windows 0x57d13a0 and 0x57d1470, labelled `Spot Px Debug` / `Perp Px Debug`, pair as the
`&Px<M>` reference form here.

Run 17 also regenerated the data inventory from the refreshed ownership inventory. Four `Expected` vtables left its
`data.tsv`: 0x6424690 and 0x64264f0 (`struct Half`, slot 0x24205f0) and 0x6425e10 and 0x6426cf0 (`struct TwapTracker`,
slot 0x2d4a300), because the serde_json readers that load them (0x1e53e00, 0x1f47e20, 0x1f14f70, 0x1f7ae10) are now
registered `foundation` / `vendored-crates`. Their slots are still orderbook windows, so vtables.py keeps them in
`EXTRA` and they stay registered as before.

Tried and not kept: the 14 `Option<Sz<M>>` Debug vtables. The node's 344-byte `<Option<Sz<M>> as Debug>::fmt`
calls the 199-byte `&Sz` body out of line at two sites; trial builds with the same `Sz` source (in the main crate or
a separate path crate) inlined it into a larger Option body, and attribute changes on `Sz::fmt` did not give 344
bytes either. Those trial builds are not part of this packet (no log); the 14 stay open.

## Option<Tif> Debug vtables (run 18, 2026-12-24)

Four open single-method vtables (size 1, align 1, null drop) have an `<Option<T> as Debug>::fmt` slot whose None test is
`cmp byte [rdi], 5`, so T is a one-byte enum with five values. Its Debug body (0x25eacf0, and the copy 0x51ad190) writes
one name from a length table (0x5f2648 / 0x91fe90) and a pointer table (0x6433d50 / 0x64a3f00) whose RELATIVE words
name `Alo`, `Ioc`, `Gtc`, `FrontendMarket` and `LiquidationMarket`: the order time in force. The crate now has
`#[derive(Debug)] pub enum Tif` with those variants, reached as `&dyn Debug` of an `Option<Tif>` field (`Tifs`,
`debug_tifs`). Rebuilt, the Option fmt is 326 bytes. Two node slots have that length and call the Tif Debug
body indirectly (0x25fe820, 0x51f7420, registered `foundation` / `rust-core`); their vtables pair:
0x64336c8 and 0x64a39d8, registered under the slot owner `foundation` with `rust-core` (library code). The other two
slots are 336 bytes and call the Tif Debug body directly (0x23209b0, not a registered window; 0x51002f0, registered as
`node115-i3912-traits-51002f0` with an `Action trait generic` label although it is this Option<Tif> fmt): they stay
open. ours.elf rebuilt as ca32b2c1..., the same sha256 in two fresh builds ([rebuild.log](rebuild.log) holds one).
Note for other lanes: the dcopy windows 0x25eacf0 and 0x51ad190 (action-wire, labelled as copies of the bincode
`IntegerType` Debug body) are the `Tif` Debug bodies; the body shape is shared, the name tables differ.

Run 18 also corrected four slot windows of `research/byte-windows/action-wire-i3912-traits-clone-debug.json` that were
tagged `vendored-crates` with an `Action trait generic` label: 0x5100700, 0x51f7830 and 0x5aa8320 are
`<Option<Cloid> as Debug>::fmt` (their vtables pair here) and 0x51002f0 is the 336-byte `<Option<Tif> as Debug>::fmt`;
all four are now `rust-core`, so the three Option<Cloid> vtables registered here carry `rust-core` instead of
`vendored-crates` (records.json `slot_dependency`). Tried and not kept: `Tif` in a separate path crate gives the
336-byte Option fmt equal to 0x23209b0 outside displacements, but its 47-byte `<&Tif as Debug>::fmt` callee reads the
names through an LLVM relative lookup table (`movsxd` + `add`) where the node body 0x25eacf0 reads an 8-byte pointer
table; that trial build is not part of this packet (no log), and 0x642da20 / 0x64a1bd8 stay open.

## Expected Slab (run 20, 2026-12-24)

After the run-20 ownership inventory refresh the data inventory lists two more referrers, and `vtables.py --write` pairs
two `Expected` vtables of `struct Slab`, 0x64255d0 and 0x64265b0 (slot 0x2420900, an orderbook window), with the crate's
rebuilt one (32 bytes, slot body equal outside rip-relative displacements, loaded text `struct Slab`). Now 213 equal,
206 registered (orderbook 136); see [offline.log](offline.log). No crate change.

## Limits

The method bodies are compared here only to tie each relocation to its target; they are counted under the code windows
that already register them, not here. The node vtables are found through the data inventory, so a vtable of this kind
that no inventoried orderbook function refers to directly is not listed.

## Reproduce

```sh
python3 research/work-items/RE-006-i3915-orderbook-expected-vtables/vtables.py
python3 tools/run_tests.py --only test_orderbook_i3915_expected_vtables_115.py
(cd research/work-items/RE-006-i3915-orderbook-expected-vtables/crate && cargo build --release --offline --locked)
```

Needs pyelftools and the pinned capture. `vtables.py --write` regenerates records.json, vtables.bin and the shard.
