# RE-002 · Trading-state encoders among the vendored-crate functions

Issue #3929, component `vendored-crates`. Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are original ELF virtual
addresses. The captured node was only read, never executed.

## Result

`harness/l` is a Rust type library of the trading state with `Serialize` implementations. Compiled with rustc 1.95.0
it gives bodies equal to 180 whole `.text` functions (120,527 bytes) outside their relocation fields. All are in
`scope.txt`, the 709 functions (444,524 bytes) assigned to this packet, and
no other packet holds them. Functions of `scope.txt` that another packet registered first are left out, also where this source matches them.

| Source of the body | Functions | Bytes |
| --- | ---: | ---: |
| `Serialize` of a type written in `harness/l` | 52 | 54,385 |
| generic of serde, serde_json 1.0.154 or rmp-serde 1.3.0 | 128 | 66,142 |

Raw equality is 112,793 of 120,527 bytes; the rest are relocation fields. The functions use 46 distinct compiled
bodies. A body used for more than one address is marked as reused in `source_kind`.

## Origin of the source

The type library was converted by script from the decoder library of `RE-010-alt-trading-state-json-trackers-and-value`:
`Serialize` replaces the decoders, and a field that the decoder defaults is left out when it equals its default.
Type names, field order and keys therefore come from the target, through that packet. They are not independent evidence.

## What counts as a match

- Every byte outside the relocation fields is equal and the extent is a complete FDE.
- Every string literal and jump table at a relocation equals the compiled one (259 operands checked).
- The function is identified by its literals (48), by an accepted caller (0), or, for a library generic only, by
  64 or more bytes of code (132). Such a generic makes no claim about its type arguments: its label says so,
  and it is registered under `foundation` with its dependency.

The other 1,949 operands (calls, panic locations, vtables) are recorded and not checked. Several types can have the
same encoder; the label then names each of them. The component of a first-party type comes from `components.json`,
which follows the neighbouring types of the same module where no earlier packet assigns one.

## Variant keys of `UntriggeredOrder`

The decoder library names the variants `s` = TrailingStop and `t` = Trigger. The encoders of the target write the
opposite. In the 14 target copies of `UntriggeredOrder::serialize`, the branch that writes `t` calls a function
writing the keys `a`, `b`, `c`, `r` and the variants `Px` and `Pct` (`TrailingStopOrder`, for example 0x2d387e0), and the
branch that writes `s` calls one writing `c` and `t` (`TriggerOrder`, for example 0x2402ed0). `harness/l/src/book.rs`
follows the encoders.

## Build configurations

The bodies depend on how rustc divides the crate. `rebuild.py` builds the library with 16, 10 and 24 codegen units and 16 units with the
`inline-maps`, `probes` or `counters-module` feature (below), and the same source as a binary crate (`l/src/one.rs`) with 16, 8 and 24 units. Some functions
match in only one of them, which says nothing about the layout of the original build.

The binary build matters for the encoders of `Level`, `PositionMap` and the pairs that hold them. They call
`L1Map::eq`, which is in another codegen unit. In the target that call is direct (`e8`). rustc emits a direct call
across codegen units only in an executable; in a library it calls through the GOT (`ff 15`), even with 2 units.
This suggests that these types are compiled in the node binary crate, not in a library.

The build with the `probes` feature adds `l/src/wrapped.rs`: newtypes whose names the target passes to
`serialize_newtype_struct` at run time (`NonceSet`, `UnvalidatedCollection`, `SideMap`) and `AbstractionKind`, the enum with the seven
names that one target writer stores. The newtypes match nothing. `AbstractionKind` carries a payload in its first four variants
(`Perp`, `Spot`, `Token`, `Pdi`, as in the decoder library of RE-008-alt-pair-contexts): with unit variants nothing matched;
with the payloads its MessagePack writers equal six target functions (0x24165b0, 0x3c2b3c0, 0x4d94160 of 1,575 bytes and
0x2416be0, 0x3c2a3b0, 0x4d95590 of 704 bytes), identified by the variant names. Like its visit_str decoders they are `exchange`. With the module present rustc divides the crate
differently, and one `collect_seq` instance of the JSON `TwapTracker` writer (`user_to_id_to_waiting`) then equals
six target functions of 2,126 bytes. Without the module, with 10, 12, 16, 20 or 24 units, it does not. These six
are matched by their code alone, as a library generic.

`LiquidationCounters` skips each of its five fields when it is zero: the target JSON writer (0x4d96a20 and two
copies) counts the non-zero fields before it writes the map. The harness serializes it only as a field of
`AbstractionCounters`, as the target does: with a single caller its MessagePack encoder is inlined into
`serialize_field::<LiquidationCounters>` (0x4e0cf10 and two copies), which stays a function of its own. A standalone
`all::<LiquidationCounters>()` gives it more callers and reverses that.

With the `counters-module` feature `AbstractionCounters` and `LiquidationCounters` have a module of their own
(`l/src/counters.rs`). The MessagePack encoder of `AbstractionCounters` (0x4d95d10 and two copies) then returns the
result pointer in rax, as the ABI requires of a function that other codegen units call; next to its caller in
`exch.rs` it is internal to that unit and LLVM keeps the pointer in another register. In the target its caller
(0x52d4c90) is a larger state encoder.

## `BookUserState` and `Level`

`BookUserState` serializes through `serde(into = UserStateSerde)`. Its target writers (0x38cef40 MessagePack, 1,134 bytes;
0x38cf970 MessagePack map, 1,013 bytes; 0x38d01e0 pretty JSON, 445 bytes) call `Clone` (0x3916060) and `From` (0x3877640)
and then write the four keys `b`, `r`, `U`, `u` unconditionally: the MessagePack header is the constant 0x84 or 0x94,
so `UserStateSerde` has no `skip_serializing_if`. `From` reads `r` (a `VecDeque<Oid>`) at +0x0, `U` (an `L1Map`) at
+0x20 and `b` (a `BTreeSet`) at +0x40, and collects `u` (the `Trigger` entries of `U`) with an `L1Map` `FromIterator`
(0x3bcb1f0). `harness/l/src/book.rs` follows this. Those writers do not match yet: in every build tried (16, 24 and 32
units, with `From` in its own module or not) rustc inlines `Clone` and `From` into each writer, where the target calls them.

With this model, the binary build with 24 units also gives both target copies of the `Level` MessagePack writer
(0x518fde0 and 0x2400520, 1,981 bytes each). With the earlier model (a `UserStateSerde` that skipped empty fields, no
`into`), the closest body reached about 0.88 of the instructions. The change alters how rustc divides the crate; `Level`
itself is unchanged.

The harness has no standalone `all::<LevelSummary<M>>()` root: in the target each `LevelSummary` writer (573 bytes,
for example 0x24019c0) has exactly one caller, a 1,064-byte JSON `Level` writer. Without the root, a second MessagePack `Level`
writer inlines it as the target does, and both copies of that writer (0x2400ce0 and 0x51909d0, 1,325 bytes each) equal
the target in the same build; the 1,064- and 1,981-byte writers still match.

`SeqMap` serializes through `indexmap::map::serde_seq` (`collect_seq(&map)`), as in RE-001-node115-cloid-tracker-writers:
the MessagePack collector of the `CloidTracker` order map (0x52dea10 and two copies, 761 bytes) takes the address of
the map, not a slice iterator. That collector does not match yet (about 0.92 of the instructions; a register spill
around the serializer configuration bytes differs).

## Reproduce

    CARGO_HOME=$(mktemp -d) python3 -B research/work-items/RE-002-node115-trading-state-encoders/rebuild.py --build NEW_DIR
    python3 -B research/work-items/RE-002-node115-trading-state-encoders/rebuild.py
    python3 -B tests/test_node115_trading_state_encoders.py

The first command needs rustc 1.95.0 and compares a clean build with the record. The others only replay it.

## Owner correction (2026-12-19, risk lead, #3916)

`components.json` now maps `RateCurve` to `exchange` instead of `risk`, following the reviewed RE-001 type table
(`type-owners.tsv`: `RateCurve`, `component:exchange`). The three `Serialize for RateCurve` windows 0x23cc000, 0x4493920 and
0x537de20 (939 B each) change component; the code writes the keys `i`, `a`, `k` and `u` of the reserve rate curve.
Bytes and window ids are unchanged; the shard was regenerated with `register()` from the stored records.
