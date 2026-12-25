# RE-001 #3914 · Oracle price freshness read (0x38bb170)

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static ELF virtual addresses. The captured program was never run.

- Component: risk (inference, see Callers and ownership). The function was on the l1-shared-p01 part list (#3914)
  because of where it sits in the address space.
- Claim: the complete .eh_frame FDE 0x38bb170..0x38bb325 (437 B) compares relocation-qualified with a Rust 1.95.0
  ThinLTO build of main.rs. 405/437 bytes are raw equal and 405/405 bytes outside the eight relocation fields are
  equal. All eight destinations are checked in the target. One new window; no raw-equal claim.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33, GNU c++filt and Rust 1.95.0:

    d=research/work-items/RE-001-node115-oracle-px-fresh-38bb170
    python3 -B "$d/verify.py"
    python3 -m unittest tests.test_risk_oracle_px_fresh_115
    sha256sum -c "$d/MANIFEST.sha256"

verify.py is the dexreg one-day window script (RE-001-i3920-dexreg-within-day) with this function's extent,
sites and controls. It builds the packet workspace twice from empty Cargo homes (opt-level 3, overflow checks,
ThinLTO, 16 codegen units, chrono 0.4.38 from src/node115-base/vendor, v0 symbols, saved objects), requires the two
builds to be identical, compares the function with the target and rejects ten corruptions. --write refreshes body.bin
and records.json. [offline.log](offline.log) is the raw output with the workspace prefix and cargo patch notes removed.

## Source shape

    pub fn px(&self, asset: u64, now: &NaiveDateTime, slow: bool) -> Option<NonZeroU64> {
        let row = self.rows.get((asset % 10000) as usize)?;
        let ttl = if slow { 1800.0 } else { 60.0 };
        let t = row.time;
        let d = duration_from_secs(ttl);
        let delta = TimeDelta::nanoseconds(i64::try_from(d.as_nanos()).unwrap_or(i64::MAX));
        if *now <= saturating_add(&t, delta) { Some(row.px) } else { None }
    }

- Observed: rows is a Vec of 96-byte rows (pointer +8, length +0x10); the price word is at +0x40 and the 12-byte
  NaiveDateTime at +0x50. Row is a repr(C) layout stand-in for those offsets; the other words are not assigned.
- saturating_add (checked_add_signed(..).unwrap_or(NaiveDateTime::MAX)) lives in the support crate, as in the dexreg
  packet. Only when ThinLTO inlines it across the crate boundary do the comparisons read NaiveDateTime::MAX through
  three pointers into .rodata 0x4679d0 (+0, +4, +8), as node #115 does. Negative result from earlier probes (not
  re-run in offline.log): with the same expression written in the calling crate (unwrap_or, as_ref().unwrap_or(&MAX),
  match, map_or, then_some, cmp/partial_cmp, DateTime<Utc>) the body is 333..399 B and MAX folds to immediates.
- duration_from_secs stands in for the foundation helper 0x15ed960 reached through GOT 0x64e0f70; only its signature
  affects the compared body.

| Object offset | Built symbol | node #115 destination |
| ---: | --- | --- |
| 77 | constant 60.0 (8 B) | 0x459718, bytes equal |
| 87 | constant 1800.0 (8 B) | 0x4592f8, bytes equal |
| 112 | support::duration_from_secs | GOT 0x64e0f70, RELATIVE to an FDE start |
| 205 | NaiveTime::overflowing_add_signed | GOT 0x64e0f78, RELATIVE to an FDE start |
| 311 | NaiveDate::add_days | GOT 0x64e0aa0, RELATIVE to an FDE start |
| 362, 369, 376 | NaiveDateTime::MAX (12 B) | 0x4679d0, 0x4679d8, 0x4679d4, bytes equal |

## Callers and ownership

Observed: node #115 reaches the function only through GOT slot 0x64e78b0 (RELATIVE to 0x38bb170). The seven
indirect calls return to 0x2be1430, 0x2c501b0, 0x4488e43, 0x54ab860, 0x54b8210, 0x55bdb90 and 0x55be450; their FDEs
are led by exchange (0x2bdf8f0, 0x54a9c70, 0x54b66b0), assets (0x2c4fe30, 0x55bd810, 0x55be0d0) and risk (0x4488e00)
in RE-001-node115-function-owners, which lists 0x38bb170 itself as unknown.
Inferred: the function is a method of the oracle price store. It sits between the registered risk windows
node115-risk-oracle-clamp-38ba5d0 and node115-risk-oracle-batch-38bb870, so it is filed under risk.

## Inferences and limits

- The owner type, the field names and the meaning of slow are not established; the names are descriptive.
- Inferred row layout: each 96-byte row is three 32-byte slots, as in the oracle batch probe
  (RE-007-risk-oracle-batch, rows Vec<[[u64; 4]; 3]> indexed by kind Spot, Mark, ExternalPerp). The price at +0x40
  and the time at +0x50 are then the price and update time of the third slot, so this read would return the external
  perp price while it is fresh. The slot meaning is not checked here.
- The 60 s / 1800 s ttl constants and the asset mod 10000 row index are observed; what they mean is inferred.
- The foundation helper 0x15ed960 and the two chrono callees are not reconstructed here.
