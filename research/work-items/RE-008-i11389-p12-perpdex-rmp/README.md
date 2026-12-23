# RE-008 #11389: node #115 MessagePack writers of PerpDex and FundingTracker (9 windows, 8,061 B)

Target: Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only. The node and
the harness are never run. Worker vendored-crates-p12 (these functions were on that part list by address;
the code is first-party exchange state: FundingTracker is registered under risk and PerpDex under
dex-registry, the components of their committed readers).

Registry note (2026-12-23): the three FundingTracker windows `0x276ac10 0x44d98d0 0x5b00190` (1,386 B
each) were registered meanwhile by `RE-002-node115-harness-rematch-map-writers` from its own rebuild. They
are still compared here but no longer registered by this packet. Likewise the three PerpDex `&mut Vec`
writers `0x2895f10 0x4200e90 0x535ef10` (446 B each) were registered by the exchange-perp-dex-rmp
clean-room rebuild (`research/byte-windows/exchange-perp-dex-rmp.json`). This packet registers the
three PerpDex `Vec` writers `0x2895bb0 0x4201050 0x535f0d0` (855 B each, 2,565 B).

## Observations (offline.log)

- 9 complete .eh_frame FDEs equal 3 compiled harness bodies outside their own relocation fields
  (7,377 of 7,377 non-relocation bytes):

  | #115 FDEs | Bytes each | Function | Non-relocation bytes |
  | --- | ---: | --- | ---: |
  | 0x276ac10, 0x44d98d0, 0x5b00190 | 1,386 | FundingTracker::serialize, Serializer<Vec<u8>> | 1,278 each |
  | 0x2895bb0, 0x4201050, 0x535f0d0 | 855 | PerpDex::serialize, Serializer<Vec<u8>> | 795 each |
  | 0x2895f10, 0x4200e90, 0x535ef10 | 446 | PerpDex::serialize, Serializer<&mut Vec<u8>> (to_vec_named) | 386 each |

- Each PerpDex Vec writer calls the FundingTracker writer of its own codegen unit (0x2895cfb,
  0x420119b, 0x535f21b). The 446-byte writers call the write_str at 0x25e8750, which grows a Vec
  (finish_grow 0x231dc90), so they are the &mut Vec<u8> instance, not the BufWriter one; the harness
  instantiates PerpDex only for those two writers so the pick is unambiguous.
- PerpDex writes a 4-entry map or array, 3 entries when perp_to_annotation (L1Map at +0x1e0) has
  length 0: skip_serializing_if. books (+0x0, Vec of 288-byte rows) goes through
  serialize_field (0x22776c0) in the Vec writer and through serialize_newtype_struct with the name
  'Books' (0x2273370) in the &mut Vec writer; funding_tracker +0x18, twap_tracker +0x188 (0x58 B).
- Every relocation is decoded in #115 and checked: one harness callee maps to one #115 function start
  per window, and every string operand (the 8 field keys written out of line) has the harness bytes.
- The body writes a 9-entry map (0x89) or array (0x99) depending on the struct-map flag of the
  rmp-serde 1.3.0 Serializer<Vec<u8>>, then the fields in this order and with these offsets:
  asset_to_premiums +0x120 (L1Map), override_impact_usd +0x0, default_clamp +0x140 (f64, written
  inline), default_impact_usd +0x148 (u64 newtype), hl_only_perps +0x150 (BTreeSet),
  use_binance_formula +0x168 (bool), perp_to_funding_multiplier +0x48, perp_to_funding_interest_rate
  +0x90, perp_to_funding_clamp +0xd8 (the last three and override_impact_usd are IndexMap-backed SeqMaps).
- The field types are the ones the committed FundingTracker readers use
  (RE-001-node115-state-json-readers harness/l/src/trackers.rs).

## Harness

harness/ is the harness of RE-008-node115-vote-tracker-rmp-serialize (rustc 1.95.0, ThinLTO,
codegen-units 16, serde 1.0.229, rmp-serde 1.3.0, jemalloc; indexmap 2.7.1 from the repo vendor tree)
with this packet's types:

- exch::SeqMap<K, V>(IndexMap<K, V>) serializes as s.collect_seq(&self.0), a sequence of (key, value)
  pairs. In #115 this is a separate function 0x2224fe0 that takes (serializer, &map); with
  self.0.iter() the call passes a slice instead and no window matches.
- trackers::FundingTracker with derive(Serialize), in a different module from SeqMap. Perp is a usize
  newtype and Ntl a u64 newtype.
- trackers::PerpDex with the readers' field order. book::Book (288 B), book::K16 and the twap rows are
  size stand-ins whose own writers stay out of line (TwapTracker 0x2d296a0 / 0x2d28e70 and Book
  0x23f7e60 are not claimed). exch::Annotation has the readers' renamed fields l, c, d, n, k.
- base_l1map's L1Map Serialize is not marked inline (with inline, the annotation map writer 0x2d57020 is
  inlined and the PerpDex windows are lost); L1Map::is_empty is new.
- trackers::BoolCompany is company only, not a #115 type. In #115 the bool field writer 0x2830440 is
  called from three functions of one codegen unit with different keys (0x274ff81, 0x27522a0, 0x276af4f).
  With FundingTracker alone, LLVM folds the constant key into the harness copy of that writer and the
  call site differs. BoolCompany gives that writer other callers. Its field names other than
  perform_auto_deleveraging (key at 0x274ff6f) are placeholders.

bodies.bin holds the harness body with every relocation field zeroed. No #115 bytes are copied into it.

## Controls (offline.log, verify.py --controls)

Each of these loses at least 3 windows (offline.log lists which): BoolCompany not instantiated;
SeqMap over self.0.iter(); default_impact_usd as f64; opt-level 2. perp_to_annotation without
skip_serializing_if and an inline L1Map Serialize each lose the 6 PerpDex windows.

Already registered, not credited here: 0x276b430 (987 B, fp-assets, labelled PerpFundingConfig) equals
the harness FundingTracker to_vec_named body; the 446-byte PerpDex writers call it.

## Inferred, not proven by these bytes

- The type names FundingTracker and PerpDex and the module split come from the field keys and the readers, not from
  symbols. The element writers (0x2242850, 0x2246990, 0x2224fe0, 0x282ebd0, 0x2830440, 0x25e9f10) are
  separate functions and are not claimed here, nor are the PerpDex callees.

## Reproduce

    python3 -B research/work-items/RE-008-i11389-p12-perpdex-rmp/verify.py
    python3 -B research/work-items/RE-008-i11389-p12-perpdex-rmp/verify.py --build
    python3 -B research/work-items/RE-008-i11389-p12-perpdex-rmp/verify.py --controls

Next: the clearinghouse writers 0x274fba0 (1,868 B, copy 0x5aec1f0) and 0x27502f0 (1,561 B, copy
0x5aec940), the other callers of the same bool field writer.
