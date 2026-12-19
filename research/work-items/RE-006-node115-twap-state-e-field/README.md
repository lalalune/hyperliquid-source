RE-006 node #115: owned TwapState E field writer (0x2e47ba0)
============================================================

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only: neither the node nor the rebuild is executed. #3915 (orderbook part p02).

What is registered
------------------

One complete `.text` FDE, 0x2e47ba0..0x2e47ca0 (256 bytes), newly registered as
`rmp_serde::encode::Compound<Vec<u8>, StructMapConfig>::serialize_field` for a u64 newtype.
It is upstream rmp-serde code, so the window carries `dependency: vendored-crates` and
component foundation, as its borrowed counterpart 0x2e47250 (node115-i3929-hse3-2e47250,
138 bytes) already does. It is not first-party orderbook credit.

Observations (target)
---------------------

* Single direct caller: 0x2d28bf3 in the TwapState writer 0x2d28a20 (840 bytes, registered by
  RE-006-twap-state-2d28220), which passes the address 0x6168cf of the key `E` in rdx and the
  u64 value in rcx.
* The body tests the struct-map flag at +0x1b, writes 0xa1 (fixstr of length 1) and the key
  byte through rdx, calls `rmp::encode::write_uint` and maps its result. The key length (1) is
  constant-propagated; the key pointer is not, so the function stays out of line.
* The body is equal to the rebuild outside its three relocation fields (call operands).

Source and build
----------------

`build.sh` repeats the state build of RE-006-twap-state-2d28220 in a temporary directory:
the RE-006-node115-orderbook-twap-writers harness, plus a `KeyControl` copy of `TwapState`
with key N instead of E and a `black_box` use of its writer in `main`, built with
`cargo +1.95.0 rustc --bin named --release --offline --locked -- -Ccodegen-units=32`
(ThinLTO, overflow checks, opt-level 3, vendored rmp 0.8.14 / rmp-serde 1.3.0 / serde 1.0.229).
The KeyControl copy keeps two one-byte keys in use so the key pointer is not constant-folded;
it is a build device, not a claim about the node source. Only the Cargo.toml path prefixes
are rewritten to absolute repository paths for the temporary copy.

Limits
------

* Callees are not shown equal: `write_uint` (0x25e9f10, 901 bytes in #115) and
  `do_reserve_and_handle` (0x231e050) are reached through relocations only (offline.log).
* The Rust type behind the value (Notional in the harness) is inferred.

Reproduce
---------

```sh
python3 research/work-items/RE-006-node115-twap-state-e-field/verify.py --self-test --rebuild
python3 tools/run_tests.py --only tests/test_twap_state_e_field_115.py
python3 research/work-items/RE-006-node115-twap-state-e-field/register.py
```

`--self-test` rejects damaged copies (extent, start, digest, relocation list, one body byte);
`--rebuild` recompiles and finds the stored body with the same relocation rows (symbol hashes
removed). offline.log records the run. MIT.
