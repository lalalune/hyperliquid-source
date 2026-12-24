# RE-002 · alloy access-list and withdrawal JSON serializers (0x22cf700, 0x22cf880, 0x22a20c0)

Issue #3906 (foundation, part p03). Target: Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 (artifacts/node/115/hl-node).

Result

One cargo build of published crates reproduces three complete #115 FDEs outside their relocation fields
(census.json, offline.log). All three are upstream code: the windows carry dependency `vendored-crates` and give no
first-party foundation credit.

| #115 extent | bytes | raw-equal | fields | function |
| --- | ---: | ---: | ---: | --- |
| 0x22cf700..0x22cf87b | 379 | 332 | 13 | alloy-eip2930 0.2.4 `AccessListItem::serialize`, serde_json 1.0.154 PrettyFormatter into Vec<u8> |
| 0x22cf880..0x22cfa4e | 462 | 418 | 12 | the same, compact into `&mut BoundedWriter` (jsonrpsee-core) |
| 0x22a20c0..0x22a2310 | 592 | 534 | 16 | alloy-eips 2.1.1 `Withdrawal::serialize`, compact into `&mut BoundedWriter` |

serde_json is built with raw_value and unbounded_depth. 0x22a20c0 was on the vendored-crates-p08 list; it falls out of
the same build. RE-002-access-list-json had left 0x22cf880 at 224 against 462 bytes.

Observed in the build (offline.log):
- Every call field lands on a complete #115 function, every GOT field on a complete function or the same import.
  Key texts (`address`, `storageKeys`, `index`, `validatorIndex`, `amount`), `Memory capacity exceeded` and the
  unreachable message are equal in both builds; the Interrupted-retry jump tables have the same function offsets;
  two panic Locations agree in line and column (664:42, 2022:9). Location file paths are not compared.
- Two build directories give the same bodies. Only codegen-units=3 for the probe crate gives them (offline.log).

Build devices (not claims about the node's source)
- `device::Ev` gives PrettyFormatter::end_object further users in the serializer's unit, so it stays out of line.
- `device::grow` reserves vectors of 2-byte and 8-byte elements, so the shared `do_reserve_and_handle` keeps its
  layout arguments (ecx=1, r8d=1). Without it 0x22cf700 builds to 357 bytes.
- `device::boxed` turns an io::Error into a trait object, so the drop glue of io::Error has its address taken and
  keeps its by-pointer argument (#115 0x2308f50). Without it the retry path passes the error by value (431 bytes).
- `bounded_w` and `bounded_a` write Withdrawal and SignedAuthorization lists into the bounded writer: in #115 these
  types (strings at 0x22a20c0 and 0x22cfd70) share `SerializeMap::end` 0x2331790 with the access-list writer. Without
  them end is inlined (691 bytes).
- The BoundedWriter copy (bw/lib.rs, from jsonrpsee-core 0.24.7 src/server/helpers.rs, MIT) is its own crate: in the
  node its write is inlined but its Vec reserve is a separate copy (0x2f1e460). Inside the probe crate write_all stays
  out of line (224 bytes). The node's exact jsonrpsee-core release is not established here.
- jemalloc ABI shim from RE-002-i3929-sysroot-btree-fromiter-census; vendored sources under src/*/vendor.

Replay (offline, static; the node is never run)

    bash research/work-items/RE-002-i3906-eip2930-pretty-json/build.sh $TMPDIR/eip
    python3 research/work-items/RE-002-i3906-eip2930-pretty-json/census.py --build $TMPDIR/eip
    python3 research/work-items/RE-002-i3906-eip2930-pretty-json/census.py --recorded
    python3 tools/run_tests.py --only tests/test_eip2930_pretty_json_115.py

--recorded needs no compiler: it rechecks bodies.bin and census.json against the node, rejects every single-bit flip
outside the relocation fields (327, 414, 528) and checks that each differing field is needed.
Registration: python3 research/work-items/RE-002-i3906-eip2930-pretty-json/register.py (windows
node115-i3906-eip2930-pretty-22cf700, -22cf880 and -22a20c0 in research/byte-windows/foundation-p03.json; the id
prefix predates the compact writers).

Not shown: unwind records (the bulk unwind run covers matched windows).
