# RE-008 #3926. drop_in_place of an Arc plus Vec-or-map record, 0x5a45720 (106 B)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only: the captured binary is never run, and the probe is compiled but never run. No gate change.

## Result

`verify.py` builds `source/main.rs` with rustc 1.95.0 (opt-level 3, ThinLTO, 4 codegen units, saved objects) twice.
The compiled `drop_5a45720` is 106 bytes, the length of the complete #115 .eh_frame FDE at 0x5a45720. It equals #115
outside its 3 relocation fields: 96 bytes raw-equal, 106 bytes equal outside relocations (offline.log). The fields are filled
with the #115 destinations and give the #115 bytes exactly. A single flipped byte is rejected at every position outside the fields.
A source control (16-byte rows changed to 24-byte rows) gives different bytes. The window is newly registered in
research/byte-windows/node-runtime-arc-list-map-drop.json as `node115-node-runtime-arc-list-map-drop-5a45720`,
component node-runtime with dependency `rust-core` (drop glue).

## Observations (#115)

- If the qword at +8 is 0x8000000000000001, the function returns without dropping anything (the outer None).
- Otherwise it decrements the strong count of the Arc at +0, and when that reaches zero it calls drop_slow through the GOT slot
  0x64e5f80 (RELATIVE 0x5a8baa0, registered as an alloc Arc::drop_slow that frees a Vec of 40-byte rows and a 0x30-byte ArcInner).
  No landing pad: the call is treated as nounwind.
- Then the qword at +8 is read again. If it is 0x8000000000000000, the function tail-calls 0x52489e0 (registered BTreeMap
  drop_in_place) with +0x10. Otherwise it is a Vec capacity: when nonzero, it tail-calls `_rjem_sdallocx(ptr=[+0x10], cap*16, 0)`
  through the GOT slot 0x64df4a0 (RELATIVE 0x635de30).
- The two direct callers are 0x5a642d5 (in 0x5a63100, node/src/connections.rs) and 0x5a7057f (in 0x5a6e1e0,
  node/src/abci_latency_sampler.rs), both owned by node-runtime in owners.tsv.gz. verify.py checks both call sites.

## Inference (layout model, not recovered source)

- `Option<Item>` with `#[repr(C)] Item { arc, tail: Tail }` and `Tail = { List(Vec<[u64; 2]>, u64), Map(MapRaw) }`.
  The u64 in `List` makes `Tail` niche-filled (the 24-byte map fits after the capacity niche). That gives the #115 tag values:
  0x8000000000000000 for Map and 0x8000000000000001 for None. rustc niche decoding keeps the 0x8000000000000000 constant in r14
  as #115 does.
- `#[repr(C)]` pins the Arc at +0. Plain rustc field order would put the niche-carrying enum first (a probe gave the Arc at +32).
  The real type therefore either has another reason for this order or is shaped differently. This is not established.
- Stand-ins: `ArcRaw` (strong count decrement, then an `extern "C"` drop_slow, which gives the GOT call and the nounwind edge)
  and `MapRaw` (calls an inline(never) function in the same crate, giving a direct tail jump). The match shows the code shape
  and offsets. It does not show the real Arc payload type or the map key and value types.

## Not established

- The real Rust types and field names, and why the real type keeps the Arc before the enum.
- Whether drop_slow is nounwind in the node because of ThinLTO attribute propagation, or for some other reason.

## Reproduce

    python3 research/work-items/RE-008-node115-arc-list-map-drop-5a45720/verify.py
