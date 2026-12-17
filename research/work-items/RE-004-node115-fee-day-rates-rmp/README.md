RE-004-node115-fee-day-rates-rmp
================================

Issue: #3913 (fees). Target: node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: the 750 B FDE at 0x54981f0 (DayRates rmp-serde Serialize) is relocation-qualified equal to a body built
from the committed harness. One window, 750 B, newly registered (it was a 749/750 partial before, not registered).

Observations (offline.log)
--------------------------
- 0x54981f0..0x54984de is one .text FDE, called by 0x549a430 (DayParent field t, registered by
  RE-004-node115-fee-day-rates-parent-rmp). It writes a map or array header (write_map_len 0x57ce100 /
  write_array_len 0x57ceba0), keys b (0x928f88), n (0x928f87), e (0x928f77) through write_str 0x57cf860,
  two FeeRateMapSerde newtype values (string 0x929be6, serializer 0x52f88e0) and collect_str 0x53072d0.
- The rebuilt body is 750 B, 703 B raw-equal, 13 relocation fields; every other byte is equal. Each relocation
  label binds one destination, strings are checked by address and content, and all 750 one-bit corruptions of the
  target are rejected.
- 0x3c1b380 (750 B, same strings, other rmp helper copies 0x3d4f6d0/0x3d50270/0x41c6110/0x419fe50/0x41b0960)
  is 704 B raw-equal to the same body. It is listed by verify.py and NOT credited (audit rule h: callees differ).

Source model
------------
harness/ is a three-crate workspace (rustc 1.95.0, opt-level 3, overflow checks, lto = "thin"):
- ftypes: the fee types (vip::DayRates { b, n: FeeRateMap with skip_serializing_if zero_map; e: chrono::NaiveDate })
  plus other types that only add callers of the rmp write helpers.
- tracker: a second crate that serializes the same types again. Without shared generics it gets its own
  DayRates::serialize mono. That mono is the compared body.
- the binary calls both.

Inference: the 750 B body appears only when DayRates is monomorphized in a crate other than the one that defines
it; the same source monomorphized in ftypes is 749 B (a scheduling difference, logged by --build). That fits #115,
where the same serializer exists twice with different helper copies (0x54981f0, 0x3c1b380). Which #115 crate holds
which copy is not established.

Unknowns: the real crate names and the other fields of the crates; the exact reason the in-crate mono is 1 byte
shorter.

Negative control: removing skip_serializing_if from n gives 598 B monos in both crates (no match).

Reproduce
---------
    python3 research/work-items/RE-004-node115-fee-day-rates-rmp/verify.py           (replay, no build)
    python3 research/work-items/RE-004-node115-fee-day-rates-rmp/verify.py --build   (cargo --offline --locked)
    python3 -m unittest tests/test_fee_day_rates_rmp_115.py

Registered window: node115-fees-day-rates-rmp-54981f0 in research/byte-windows/fp-fees.json.
New code is MIT.
