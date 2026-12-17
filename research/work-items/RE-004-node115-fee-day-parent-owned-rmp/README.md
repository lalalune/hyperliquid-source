RE-004 (#3913): DayParent and DayRates rmp-serde serializers into an owned Vec<u8> (2 windows, 2322 B relocation-qualified)
=======================================================================================================================

Status: matches (relocation-qualified) for two new #115 windows. No gate flip.

Observations (offline.log)
- 0x5499a20 (1353 B) is the rmp_serde::Serializer<Vec<u8>> (owned writer) mono of DayParent
  {r: FeeRateMap skipped when zero, b skipped when zero, t: Option<DayRates>, s: f64 skipped when zero}.
  It calls 0x5497ae0 (969 B), the owned-writer DayRates mono {b, n: FeeRateMap skipped when zero,
  e: chrono::NaiveDate via collect_str}.
- harness/ = the two-crate harness of RE-004-node115-fee-day-rates-rmp (ftypes + tracker, chrono
  0.4.38 vendored path dependency) with two changes: DayParent.b is a Frac(f64) newtype, and both crates
  call ser_rmp_owned. The tracker crate's owned-writer monos are compared: raw-equal 925/969 and
  1300/1353, every other byte is a relocation field. The ftypes crate's DayParent body is identical;
  its DayRates owned mono is 968 B (scheduling), the tracker one is 969 B (sizes printed by --build).
- Relocation fields are bound: per-window pinned call destinations (UNITS[*].calls, including
  0x5499a20 -> 0x5497ae0), FeeRateMapSerde name bytes compared. Every one-bit change is rejected.
- Negative controls, scoped: A (borrowed &mut Vec writer in both crates) reproduces neither body;
  B (DayParent.b as plain f64) does not reproduce the DayParent body (sizes logged).

Inference
- DayParent.b is a derived f64 newtype in #115 (as StakeDiscountTier's fields): with plain f64 the
  owned DayParent body differs (control B). Its meaning is not recovered.

Not claimed / unknowns
- Callees are not credited; rebuilt helper sizes (write_map_len 317 B, serialize_newtype_struct 606 B)
  differ from the #115 callees (291 B, 772 B; printed by replay).
- Twins 0x3c1b670, 0x28b5d90 (DayRates) and 0x3c1d2e0, 0x28b7fa0 (DayParent) call other function
  copies and are not credited (audit rule h).

Reproduce: python3 verify.py (replay); python3 verify.py --build (rebuild + negative controls; needs
the crates of harness/Cargo.lock in the cargo cache). Overlap check: python3 tools/byte_window_overlaps.py.
