# RE-002 · alloy-eip2930 AccessListItem::serialize into serde_json's PrettyFormatter (0x22cf700)

Issue #3906 (foundation, part p03). Target: Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 (artifacts/node/115/hl-node).

Result

The #115 function 0x22cf700..0x22cf87b (379 bytes, one complete FDE) is reproduced by a cargo build of published
crates: `<alloy_eip2930::AccessListItem as Serialize>::serialize` (alloy-eip2930 0.2.4) monomorphised for
`&mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>` (serde_json 1.0.154, raw_value and unbounded_depth).
The linked body is 379 bytes, 330 raw-equal, with no difference outside its 13 relocation fields (52 bytes), as
offline.log records. It is upstream code: the window carries dependency `vendored-crates` and is no first-party
foundation credit. Its only #115 caller is the collect_seq at 0x2571150 (an access-list Vec serializer).

Observed in the build (offline.log):
- The 13 fields resolve to complete #115 functions (serialize_key 0x26077c0, alloy-primitives FixedBytes serializer
  0x298b150, serialize_entry for storageKeys 0x25bab60, PrettyFormatter::end_object 0x232b070, RawVecInner reserve
  0x231e050 twice), two GOT panic imports, the key texts `address` and `storageKeys`, the unreachable message,
  and two panic Locations whose line and column agree (664:42, 2022:9). The Location file paths are not compared.
- Two build directories give the same body. Only codegen-units=3 for the probe crate gives this body (sweep in
  offline.log); other counts inline end_object (648 or 675 bytes).

Build devices (not claims about the node's source)
- `device::Ev` gives PrettyFormatter::end_object further users in the serializer's unit, so it stays out of line.
- `device::grow` reserves vectors of 2-byte and 8-byte elements, so the shared `do_reserve_and_handle` keeps its
  layout arguments (ecx=1, r8d=1 at the two call sites). Without it the build is 357 bytes (offline.log, last sweep).
- jemalloc ABI shim from RE-002-i3929-sysroot-btree-fromiter-census; vendored sources under src/*/vendor.

Replay (offline, static; the node is never run)

    bash research/work-items/RE-002-i3906-eip2930-pretty-json/build.sh $TMPDIR/eip
    python3 research/work-items/RE-002-i3906-eip2930-pretty-json/census.py --build $TMPDIR/eip
    python3 research/work-items/RE-002-i3906-eip2930-pretty-json/census.py --recorded
    python3 tools/run_tests.py --only tests/test_eip2930_pretty_json_115.py

--recorded needs no compiler: it rechecks bodies.bin and census.json against #115, rejects all 327 single-bit flips
outside the relocation fields, and checks that each of the 13 differing fields is needed.
Registration: python3 research/work-items/RE-002-i3906-eip2930-pretty-json/register.py (window
node115-i3906-eip2930-pretty-22cf700, shard research/byte-windows/foundation-p03.json).

Not shown: the unwind record (the bulk unwind run covers matched windows), and the neighbour 0x22cf880 (compact
jsonrpsee writer), which this harness does not build yet.
