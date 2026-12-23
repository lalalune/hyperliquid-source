RE-002 #11389: serde_core Ipv4Addr::serialize into serde_json value::Serializer 0x50a2410
======================================================================================

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The captured node was only read, never executed. Lane vendored-crates-p19 (0x50a2410 is on its part
list, where its nearest-label guess was a PrettyFormatter `serialize_entry`; the body is not that).

Result
------

**1 new window, 326 bytes**: 0x50a2410..0x50a2556 equals the harness build of
`<core::net::Ipv4Addr as serde_core::Serialize>::serialize::<serde_json::value::Serializer>` outside its
relocation fields (294 of 294 non-relocation bytes, 300 of 326 raw), and every relocation field resolves
(`records.json`, produced by `verify.py`; run output in `offline.log`):

* two references to the 200-byte decimal digit-pair literal equal the harness literal;
* three calls to `serde_core::ser::impls::format_u8` resolve to the registered 0x50a3340;
* the GOT references go to the `_rjem_malloc`, `memcpy` and `alloc::raw_vec::handle_error` slots.

Observations
------------

* The body formats four octets into a 15-byte buffer of dots (first octet inline, three `format_u8` calls), allocates
  the string and stores `0x8000000000000003` as the first word of the returned `Value`: that is `Value::String`
  when `Value::Object` is the niche-carrying variant.
* Its only direct caller is 0x51065b4 inside the registered `value::Serializer::serialize_newtype_variant`
  0x51064f0, matching a newtype variant around `Ipv4Addr` (the harness crate has the newtype variant `NodeIp::Ip`
  holding an `Ipv4Addr`).
* `control.sh` builds the same harness with and without serde_json `preserve_order` (output in offline.log): with it
  there is one 326-byte instance; without it the `value::Serializer` instance is 316 bytes (it stores a one-byte tag),
  as are the two serde `Content` instances present in both builds.

Inferences
----------

* The node serde_json is built with `preserve_order` (Object is an `IndexMap`), consistent with other packets
  that enable it. indexmap is pinned to the vendored 2.7.1 (versions.tsv); this body does not depend on it.
* Upstream code (serde_core / serde_json), registered under foundation with `dependency: vendored-crates`; not
  first-party credit.

Build device
------------

`harness/` is a copy of the RE-010-i3912-direct-action-serializers harness (rustc 1.95.0, opt-level 3, ThinLTO,
16 codegen units, overflow checks, tikv-jemallocator 0.6.0, the src/node115-alt-trading-action-serialize crate) with
serde_json `preserve_order`, indexmap 2.7.1 patched in, and a `jv` binary: that harness `containers2` driver plus
`serde_json::to_value` of a `CValidatorAction`.

Reproduce
---------

    python3 research/work-items/RE-002-node115-p19-json-value-ipv4/verify.py
    sh research/work-items/RE-002-node115-p19-json-value-ipv4/control.sh

`verify.py --write` regenerates `records.json` and `body.bin` from a fresh build.
