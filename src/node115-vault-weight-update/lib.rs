//! Selected amount prepass, snapshot and writeback of node #115 0x44ad9e0.
pub mod amount;
mod membership;
pub mod reserve;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq)]
pub struct Value {
    pub ratio: f64,
    /// Remaining bytes of the native 48-byte value.
    pub tail: [u8; 40],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    BeforeSignedOverflow,
}

/// Assumes valid logical map/iterator and normal allocator and entry returns.
/// Inputs and map reflect a normally completed prior prepass.
pub fn continuation_after_normal_prepass(
    map: &mut BTreeMap<[u8; 20], Value>,
    target: [u8; 20],
    initial: i64,
    delta: i64,
    seed: [u8; 12],
) -> Result<(), Stop> {
    let sum = initial
        .checked_add(delta)
        .ok_or(Stop::BeforeSignedOverflow)?;
    WeightChange {
        initial,
        delta,
        sum,
    }
    .write_back(map, target, seed);
    Ok(())
}

/// Inputs saved across the optional amount lookups in #115.
#[must_use]
pub struct WeightChange {
    initial: i64,
    delta: i64,
    sum: i64,
}

/// Logical view of the owner fields read on a positive weight change.
pub struct AmountOwner<'a> {
    pub key: [u8; 20],
    pub mode: u32,
    /// None for an absent root. Otherwise supply all stored keys in tree order.
    pub children: Option<&'a [[u8; 20]]>,
}

/// Distinct location records passed to the same reporting helper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverflowSite {
    Total,
    ChildAmount,
}

/// Diagnostics in call order, including those before a conversion stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WeightOverflow {
    Change(OverflowSite),
    Lookup([u8; 20], amount::IndexedOverflow),
}

impl WeightChange {
    /// A stopped owner or child conversion never reaches the map snapshot.
    pub fn prepare_indexed(
        initial: i64,
        delta: i64,
        owner: AmountOwner<'_>,
        amounts: &amount::IndexedAmounts<'_>,
        parameters: &[[u64; 12]],
        report: impl FnMut(WeightOverflow),
    ) -> Result<Self, amount::BaseStop> {
        Self::try_prepare(
            initial,
            delta,
            owner,
            |key, report| {
                amounts.amount_with_parameters(key, parameters, |site| {
                    report(WeightOverflow::Lookup(key, site))
                })
            },
            report,
        )
    }

    /// Includes the amount calls preceding the snapshot. Assumes stable owner
    /// fields and normal helper returns. Lookup effects may change the map
    /// subsequently supplied to write_back.
    pub fn prepare_with_lookups(
        initial: i64,
        delta: i64,
        owner: AmountOwner<'_>,
        mut amount: impl FnMut([u8; 20]) -> i64,
        mut report: impl FnMut(OverflowSite),
    ) -> Self {
        Self::try_prepare(
            initial,
            delta,
            owner,
            |key, _| Ok::<_, std::convert::Infallible>(amount(key)),
            |event| {
                if let WeightOverflow::Change(site) = event {
                    report(site)
                }
            },
        )
        .unwrap()
    }

    fn try_prepare<E, F: FnMut(WeightOverflow)>(
        initial: i64,
        delta: i64,
        owner: AmountOwner<'_>,
        mut amount: impl FnMut([u8; 20], &mut F) -> Result<i64, E>,
        mut report: F,
    ) -> Result<Self, E> {
        let change = Self::prepare(initial, delta, || {
            report(WeightOverflow::Change(OverflowSite::Total))
        });
        if delta > 0 {
            let mut aggregate = amount(owner.key, &mut report)?;
            if owner.mode == 2 {
                for &key in owner.children.unwrap_or_default() {
                    let next = amount(key, &mut report)?;
                    aggregate = aggregate.checked_add(next).unwrap_or_else(|| {
                        report(WeightOverflow::Change(OverflowSite::ChildAmount));
                        aggregate.saturating_add(next)
                    });
                }
            }
            // At 0x44adcec the accumulator is overwritten before snapshot.
        }
        Ok(change)
    }

    /// Prepare before the prepass. The diagnostic at 0x44ae2c4 may return.
    /// The existing checked continuation remains available to stop on overflow.
    pub fn prepare(initial: i64, delta: i64, report_overflow: impl FnOnce()) -> Self {
        let sum = initial.checked_add(delta).unwrap_or_else(|| {
            report_overflow();
            initial.saturating_add(delta)
        });
        Self {
            initial,
            delta,
            sum,
        }
    }

    /// Apply to the map as it stands after any prepass effects.
    pub fn write_back(self, map: &mut BTreeMap<[u8; 20], Value>, target: [u8; 20], seed: [u8; 12]) {
        let Self {
            initial,
            delta,
            sum,
        } = self;
        let denom = (sum.max(0) as f64) / 1_000_000.0;
        let old = (initial as f64) / 1_000_000.0;
        let increment = (delta as f64) / 1_000_000.0;
        let mut snapshot: BTreeMap<[u8; 20], f64> = map
            .iter()
            .map(|(key, value)| (*key, value.ratio * old))
            .collect();
        *snapshot.entry(target).or_insert(0.0) += increment;
        for (key, numerator) in snapshot {
            let ratio = if denom == 0.0 || !numerator.is_finite() || numerator < 1e-7 {
                0.0
            } else {
                let value = numerator / denom;
                if value == f64::INFINITY {
                    0.0
                } else {
                    value
                }
            };
            let value = map.entry(key).or_insert_with(|| {
                let mut tail = [0; 40];
                tail[16..28].copy_from_slice(&seed);
                tail[28..40].copy_from_slice(&seed);
                Value { ratio: 0.0, tail }
            });
            value.ratio = ratio;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn v(ratio: f64, marker: u8) -> Value {
        Value {
            ratio,
            tail: [marker; 40],
        }
    }
    #[test]
    fn snapshot_seed_and_writeback_preserve_old_metadata() {
        let mut m = BTreeMap::from([([1; 20], v(0.25, 9)), ([2; 20], v(0.75, 8))]);
        continuation_after_normal_prepass(&mut m, [1; 20], 4_000_000, 2_000_000, [3; 12]).unwrap();
        assert_eq!(m[&[1; 20]].ratio, 0.5);
        assert_eq!(m[&[2; 20]].ratio, 0.5);
        assert_eq!(m[&[1; 20]].tail, [9; 40]);
        assert_eq!(m[&[2; 20]].tail, [8; 40]);
    }
    #[test]
    fn vacancy_has_repeated_seed_and_snapshot_uses_prior_values() {
        let mut m = BTreeMap::from([([1; 20], v(1.0, 7))]);
        continuation_after_normal_prepass(&mut m, [2; 20], 1_000_000, 1_000_000, [4; 12]).unwrap();
        assert_eq!(m[&[1; 20]].ratio, 0.5);
        assert_eq!(m[&[2; 20]].ratio, 0.5);
        assert_eq!(&m[&[2; 20]].tail[..16], &[0; 16]);
        assert_eq!(&m[&[2; 20]].tail[16..], &[4; 24]);
    }
    #[test]
    fn exceptional_numerators_and_zero_denominator_become_positive_zero() {
        let mut m = BTreeMap::from([
            ([1; 20], v(f64::NAN, 1)),
            ([2; 20], v(-1.0, 2)),
            ([3; 20], v(f64::INFINITY, 3)),
        ]);
        continuation_after_normal_prepass(&mut m, [4; 20], 1_000_000, 0, [0; 12]).unwrap();
        for item in m.values() {
            assert_eq!(item.ratio.to_bits(), 0);
        }
        continuation_after_normal_prepass(&mut m, [4; 20], 0, 0, [0; 12]).unwrap();
        for item in m.values() {
            assert_eq!(item.ratio.to_bits(), 0);
        }
    }
    #[test]
    fn stop_paths_do_not_mutate() {
        let mut m = BTreeMap::from([([1; 20], v(0.5, 1))]);
        let before = m.clone();
        assert_eq!(
            continuation_after_normal_prepass(&mut m, [2; 20], i64::MAX, 1, [0; 12]),
            Err(Stop::BeforeSignedOverflow)
        );
        assert_eq!(m, before);
    }
    #[test]
    fn minimum_numerator_is_inclusive_and_infinite_quotient_is_zeroed() {
        let boundary = 1e-7_f64;
        let below = f64::from_bits(boundary.to_bits() - 1);
        let above = f64::from_bits(boundary.to_bits() + 1);
        let mut m = BTreeMap::from([
            ([1; 20], v(below, 1)),
            ([2; 20], v(boundary, 2)),
            ([3; 20], v(above, 3)),
            ([4; 20], v(f64::MAX, 4)),
        ]);
        // initial/1e6 = 1; positive total is 1e-6, making MAX / denom overflow.
        continuation_after_normal_prepass(&mut m, [5; 20], 1_000_000, -999_999, [0; 12]).unwrap();
        assert_eq!(m[&[1; 20]].ratio, 0.0);
        assert_eq!(m[&[2; 20]].ratio, boundary / 1e-6);
        assert_eq!(m[&[3; 20]].ratio, above / 1e-6);
        assert_eq!(m[&[4; 20]].ratio, 0.0);
    }
}

#[test]
fn returning_diagnostic_preserves_original_operands() {
    let mut reports = 0;
    for (initial, delta, expected, count) in [
        (i64::MAX, i64::MAX, [1.0, 1.0], 1),
        (i64::MIN, -1, [0.0, 0.0], 2),
        (i64::MAX, 0, [1.0, 0.0], 2),
    ] {
        let mut map = BTreeMap::from([(
            [1; 20],
            Value {
                ratio: 1.0,
                tail: [7; 40],
            },
        )]);
        let change = WeightChange::prepare(initial, delta, || reports += 1);
        assert_eq!(reports, count);
        change.write_back(&mut map, [2; 20], [3; 12]);
        assert_eq!(map[&[1; 20]].ratio, expected[0]);
        assert_eq!(map[&[2; 20]].ratio, expected[1]);
        assert_eq!(map[&[1; 20]].tail, [7; 40]);
        assert_eq!(&map[&[2; 20]].tail[16..], &[3; 24]);
    }
}

#[test]
fn prepass_effects_precede_snapshot_but_aggregate_is_discarded() {
    let mut map = BTreeMap::new();
    let mut keys = Vec::new();
    let mut reports = Vec::new();
    let owner = AmountOwner {
        key: [9; 20],
        mode: 2,
        children: Some(&[[1; 20], [2; 20], [3; 20]]),
    };
    let change = WeightChange::prepare_with_lookups(
        1_000_000,
        1_000_000,
        owner,
        |key| {
            keys.push(key[0]);
            match key[0] {
                9 => i64::MAX,
                1 => 1,
                2 => -1,
                3 => {
                    map.insert(
                        key,
                        Value {
                            ratio: 0.5,
                            tail: [8; 40],
                        },
                    );
                    1
                }
                _ => unreachable!(),
            }
        },
        |site| reports.push(site),
    );
    assert_eq!(keys, [9, 1, 2, 3]);
    assert_eq!(reports, [OverflowSite::ChildAmount]);
    change.write_back(&mut map, [1; 20], [0; 12]);
    assert_eq!(map[&[3; 20]].ratio, 0.25);
    assert_eq!(map[&[1; 20]].ratio, 0.5);
}

#[test]
fn prepass_skips_nonpositive_delta_and_gates_children() {
    for (delta, mode, children, calls) in [
        (-1, 2, Some(&[[7; 20]][..]), 0),
        (0, 2, Some(&[[7; 20]][..]), 0),
        (1, 258, Some(&[[7; 20]][..]), 1),
        (1, 2, None, 1),
        (1, 2, Some(&[][..]), 1),
        (1, 2, Some(&[[7; 20]][..]), 2),
    ] {
        let mut n = 0;
        let _change = WeightChange::prepare_with_lookups(
            5,
            delta,
            AmountOwner {
                key: [7; 20],
                mode,
                children,
            },
            |_| {
                n += 1;
                0
            },
            |_| unreachable!(),
        );
        assert_eq!(n, calls);
    }
}

/// Reporting sites after 0x44aee4c returns to the admitted transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordOverflow {
    Unsigned,
    Signed,
}

impl WeightChange {
    /// Complete the admitted transfer's weight update and source record.
    /// The transfer rejects negative amounts before calling the weight helper.
    /// Return the scaled amount written to result+8, or None for that excluded input.
    pub fn settle_transfer(
        self,
        map: &mut BTreeMap<[u8; 20], Value>,
        source: [u8; 20],
        aux: [u8; 12],
        mut report: impl FnMut(RecordOverflow),
    ) -> Option<f64> {
        let delta = self.delta;
        let amount = u64::try_from(delta).ok()?;
        self.write_back(map, source, aux);

        // Resolve the source after insertion. The tail begins at value+8.
        let tail = &mut map.get_mut(&source).unwrap().tail;
        let unsigned = u64::from_le_bytes(tail[..8].try_into().unwrap());
        let updated = unsigned.checked_add(amount).unwrap_or_else(|| {
            report(RecordOverflow::Unsigned);
            u64::MAX
        });
        tail[..8].copy_from_slice(&updated.to_le_bytes());

        let signed = i64::from_le_bytes(tail[8..16].try_into().unwrap());
        let updated = signed.checked_add(delta).unwrap_or_else(|| {
            report(RecordOverflow::Signed);
            i64::MAX
        });
        tail[8..16].copy_from_slice(&updated.to_le_bytes());
        tail[28..40].copy_from_slice(&aux);
        Some(delta as f64 / 1_000_000.0)
    }
}

#[test]
fn admitted_record_effects_require_nonnegative_delta() {
    let mut map = BTreeMap::new();
    let result = WeightChange::prepare(10, -1, || unreachable!()).settle_transfer(
        &mut map,
        [1; 20],
        [2; 12],
        |_| unreachable!(),
    );
    assert_eq!(result, None);
    assert!(map.is_empty());
}

#[test]
fn transfer_reports_unsigned_before_signed_and_keeps_first_stamp() {
    let key = [204; 20];
    let mut tail = [0xa5; 40];
    tail[..8].copy_from_slice(&u64::MAX.to_le_bytes());
    tail[8..16].copy_from_slice(&i64::MAX.to_le_bytes());
    let mut map = BTreeMap::from([(key, Value { ratio: 0.75, tail })]);
    let mut events = Vec::new();
    let result = WeightChange::prepare(0, 1, || unreachable!()).settle_transfer(
        &mut map,
        key,
        [7; 12],
        |site| events.push(site),
    );
    assert_eq!(events, [RecordOverflow::Unsigned, RecordOverflow::Signed]);
    assert_eq!(result, Some(0.000001));
    tail[28..].fill(7);
    assert_eq!(map[&key], Value { ratio: 1.0, tail });
}

/// Logical inputs to #115 0x44ae810. Children must be the valid set in
/// traversal order (empty for an absent root or zero count).
pub struct Transfer<'a> {
    pub vault: [u8; 20],
    pub source: [u8; 20],
    pub leader: [u8; 20],
    pub mode: u64,
    pub policy: u8,
    pub flags: u8,
    pub children: &'a [[u8; 20]],
    pub delta: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AdmissionStop<E> {
    Rejected(u16),
    Lookup(E),
    NegativeAmountPanic,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AdmissionEvent {
    ChildOverflow,
    LeaderTotalOverflow,
    Log(u16),
}

/// Saved arguments at the debit boundary. Consume once after admission.
#[must_use]
pub struct Admitted<'a> {
    transfer: Transfer<'a>,
    initial: i64,
}

impl Admitted<'_> {
    pub fn initial(&self) -> i64 {
        self.initial
    }

    pub fn transfer(&self) -> &Transfer<'_> {
        &self.transfer
    }
}

/// Vault may enter with negative equity (#115 0x421a3c0).
#[inline(never)]
pub fn allows_negative(address: &[u8; 20]) -> bool {
    address
        == &[
            46, 61, 148, 240, 86, 39, 3, 178, 92, 131, 48, 138, 5, 4, 109, 218, 249, 168, 221, 20,
        ]
        || address
            == &[
                176, 165, 95, 19, 210, 47, 102, 230, 212, 149, 172, 152, 17, 56, 65, 178, 50, 110,
                149, 64,
            ]
        || address
            == &[
                94, 23, 126, 94, 57, 192, 244, 228, 33, 245, 134, 90, 109, 139, 238, 216, 217, 33,
                203, 112,
            ]
        || address
            == &[
                46, 213, 196, 72, 78, 163, 255, 139, 87, 213, 242, 251, 21, 42, 64, 217, 242, 182,
                131, 8,
            ]
        || address
            == &[
                106, 135, 80, 164, 204, 207, 253, 179, 148, 167, 187, 233, 212, 208, 220, 239, 35,
                251, 20, 23,
            ]
        || address
            == &[
                208, 118, 28, 40, 25, 69, 236, 8, 77, 50, 68, 21, 187, 6, 6, 190, 44, 141, 243, 130,
            ]
        || address
            == &[
                203, 244, 223, 186, 140, 223, 149, 88, 232, 21, 83, 176, 143, 13, 124, 145, 11,
                140, 78, 144,
            ]
        || address
            == &[
                79, 190, 99, 77, 51, 40, 177, 213, 111, 16, 91, 136, 126, 210, 93, 203, 44, 113,
                184, 141,
            ]
}
/// Bypass the vault share test or the source reserve lookup (#115 0x421a520).
#[inline(never)]
pub fn reserve_exempt(address: &[u8; 20]) -> bool {
    address
        == &[
            1, 4, 97, 193, 78, 20, 106, 195, 95, 228, 34, 113, 189, 193, 19, 78, 227, 28, 112, 58,
        ]
        || address
            == &[
                49, 202, 131, 149, 207, 131, 125, 224, 139, 36, 218, 63, 102, 14, 119, 118, 29,
                251, 151, 75,
            ]
        || address
            == &[
                118, 132, 132, 247, 226, 235, 182, 117, 197, 120, 56, 54, 108, 2, 174, 153, 186,
                42, 155, 8,
            ]
        || address
            == &[
                198, 76, 192, 11, 70, 16, 27, 212, 10, 161, 195, 18, 17, 149, 232, 92, 11, 9, 24,
                216,
            ]
        || address
            == &[
                7, 190, 213, 192, 131, 6, 224, 38, 121, 126, 94, 169, 60, 41, 58, 188, 86, 115,
                194, 173,
            ]
        || address
            == &[
                147, 226, 85, 29, 130, 29, 218, 16, 128, 163, 114, 240, 176, 75, 134, 70, 131, 32,
                51, 61,
            ]
        || address
            == &[
                161, 80, 153, 163, 11, 191, 46, 104, 148, 45, 111, 76, 67, 215, 13, 4, 250, 234,
                176, 160,
            ]
        || address
            == &[
                223, 194, 75, 7, 123, 193, 66, 90, 209, 222, 167, 91, 203, 111, 129, 88, 225, 13,
                243, 3,
            ]
}

impl<'a> Transfer<'a> {
    /// Use the vault key for both transfer guards. Source exemptions are
    /// evaluated separately when the capacity lookup is reached.
    pub fn admit_by_address<E>(
        self,
        map: &BTreeMap<[u8; 20], Value>,
        lookup: impl FnMut([u8; 20]) -> Result<i64, E>,
        available: impl FnOnce([u8; 20]) -> Result<u64, E>,
        report: impl FnMut(AdmissionEvent),
    ) -> Result<Admitted<'a>, AdmissionStop<E>> {
        let guards = [allows_negative(&self.vault), reserve_exempt(&self.vault)];
        self.try_admit(map, guards, lookup, available, report)
    }

    /// The two membership bits are results for this vault from the pure
    /// predicates at 0x421a3c0 and 0x421a520, respectively.
    pub fn admit<E>(
        self,
        map: &BTreeMap<[u8; 20], Value>,
        [allow_negative, bypass_share]: [bool; 2],
        lookup: impl FnMut([u8; 20]) -> Result<i64, E>,
        available: impl FnOnce([u8; 20]) -> u64,
        report: impl FnMut(AdmissionEvent),
    ) -> Result<Admitted<'a>, AdmissionStop<E>> {
        self.try_admit(
            map,
            [allow_negative, bypass_share],
            lookup,
            |key| Ok(available(key)),
            report,
        )
    }

    /// A source conversion can stop after the share gate but before the
    /// requested amount is checked for negativity at 0x44aec06.
    pub fn try_admit<E>(
        self,
        map: &BTreeMap<[u8; 20], Value>,
        [allow_negative, bypass_share]: [bool; 2],
        mut lookup: impl FnMut([u8; 20]) -> Result<i64, E>,
        available: impl FnOnce([u8; 20]) -> Result<u64, E>,
        mut report: impl FnMut(AdmissionEvent),
    ) -> Result<Admitted<'a>, AdmissionStop<E>> {
        use AdmissionStop::*;
        let other = self.source != self.leader;
        if other && self.mode == 1 {
            return Err(Rejected(0x16));
        }
        if other && self.policy == 0 {
            return Err(Rejected(0x17));
        }
        let mut initial = lookup(self.vault).map_err(Lookup)?;
        if self.mode as u32 == 2 {
            for &key in self.children {
                let child = lookup(key).map_err(Lookup)?;
                initial = initial.checked_add(child).unwrap_or_else(|| {
                    report(AdmissionEvent::ChildOverflow);
                    initial.saturating_add(child)
                });
            }
        }
        if initial < 0 && !allow_negative {
            return Err(Rejected(9));
        }
        if self.flags == 0 && self.mode as u32 != 1 && other && !bypass_share {
            let ratio = map.get(&self.leader).ok_or(Rejected(2))?.ratio;
            let product = initial as f64 * ratio;
            let units = if product.is_finite() {
                product as i64
            } else {
                0
            };
            let share = units as f64 / 1_000_000.0;
            // The unsigned operation precedes both the floor and sign checks.
            let total = (initial.max(0) as u64)
                .checked_add(self.delta as u64)
                .unwrap_or_else(|| {
                    report(AdmissionEvent::LeaderTotalOverflow);
                    u64::MAX
                });
            // Every nonzero denominator here is at least 1e-6.
            if share < 1e-7 || total == 0 || share / (total as f64 / 1_000_000.0) < 0.05 {
                return Err(Rejected(2));
            }
        }
        let capacity = available(self.source).map_err(Lookup)?;
        let requested = u64::try_from(self.delta).map_err(|_| NegativeAmountPanic)?;
        if capacity < requested {
            report(AdmissionEvent::Log(0x34));
            return Err(Rejected(0x2d));
        }
        Ok(Admitted {
            transfer: self,
            initial,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Movement {
    Debit([u8; 20], u64),
    Credit([u8; 20], u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettlementEvent {
    DebitOverflow,
    CreditOverflow,
    Weight(WeightOverflow),
    Record(RecordOverflow),
}

impl Admitted<'_> {
    /// Continue at #115 0x44aed88. Each helper may change context+0x4a8,
    /// so read the signed balance after it returns. Supply the indexed view
    /// as it stands after credit. On a conversion stop the context effects
    /// have already occurred, but the weight map has not been written.
    pub fn settle_indexed(
        self,
        balance: &mut i64,
        mut apply: impl FnMut(Movement, &mut i64),
        post_credit: &amount::IndexedAmounts<'_>,
        parameters: &[[u64; 12]],
        map: &mut BTreeMap<[u8; 20], Value>,
        aux: [u8; 12],
        mut report: impl FnMut(SettlementEvent),
    ) -> Result<f64, amount::BaseStop> {
        self.move_balances(balance, &mut |m, b, _| apply(m, b), &mut |event| {
            if let LedgerEvent::Settlement(e) = event {
                report(e);
            }
        });
        self.finish(map, aux, report, |key, report| {
            post_credit.amount_with_parameters(key, parameters, report)
        })
    }

    /// Apply both helpers to the same base rows used at admission. Row
    /// overflow precedes the corresponding aggregate check. No rollback
    /// occurs if a later weight lookup stops.
    pub fn settle_ledger(
        self,
        balance: &mut i64,
        ledger: &mut BaseLedger,
        inputs: &LedgerInputs<'_>,
        map: &mut BTreeMap<[u8; 20], Value>,
        aux: [u8; 12],
        mut report: impl FnMut(LedgerEvent),
    ) -> Result<f64, amount::BaseStop> {
        self.move_balances(
            balance,
            &mut |movement, _, emit| {
                ledger.apply(movement, || emit(LedgerEvent::RowOverflow(movement)));
            },
            &mut report,
        );
        self.finish(
            map,
            aux,
            |e| report(LedgerEvent::Settlement(e)),
            |key, emit| ledger.amount(key, inputs, emit),
        )
    }

    fn move_balances(
        &self,
        balance: &mut i64,
        apply: &mut impl FnMut(Movement, &mut i64, &mut dyn FnMut(LedgerEvent)),
        emit: &mut dyn FnMut(LedgerEvent),
    ) {
        let t = &self.transfer;
        let amount = t.delta as u64; // Nonnegative by admission.
        apply(Movement::Debit(t.source, amount), balance, emit);
        *balance = balance.checked_sub(t.delta).unwrap_or_else(|| {
            emit(LedgerEvent::Settlement(SettlementEvent::DebitOverflow));
            i64::MIN
        });
        apply(Movement::Credit(t.vault, amount), balance, emit);
        *balance = balance.checked_add(t.delta).unwrap_or_else(|| {
            emit(LedgerEvent::Settlement(SettlementEvent::CreditOverflow));
            i64::MAX
        });
    }

    fn finish(
        self,
        map: &mut BTreeMap<[u8; 20], Value>,
        aux: [u8; 12],
        mut report: impl FnMut(SettlementEvent),
        mut lookup: impl FnMut(
            [u8; 20],
            &mut dyn FnMut(amount::IndexedOverflow),
        ) -> Result<i64, amount::BaseStop>,
    ) -> Result<f64, amount::BaseStop> {
        let t = self.transfer;
        let owner = AmountOwner {
            key: t.vault,
            mode: t.mode as u32,
            children: Some(t.children),
        };
        let change = WeightChange::try_prepare::<_, &mut dyn FnMut(WeightOverflow)>(
            self.initial,
            t.delta,
            owner,
            |key, emit| lookup(key, &mut |site| (*emit)(WeightOverflow::Lookup(key, site))),
            &mut |event| report(SettlementEvent::Weight(event)),
        )?;
        Ok(change
            .settle_transfer(map, t.source, aux, |event| {
                report(SettlementEvent::Record(event))
            })
            .expect("admission checked the amount sign"))
    }
}

/// Logical base rows at context+0x60 and address membership at +0x128.
/// The separate position set at +0x110 is unchanged by these writes.
#[derive(Default)]
pub struct BaseLedger {
    pub rows: BTreeMap<[u8; 20], amount::BaseFallback>,
    pub members: std::collections::BTreeSet<[u8; 20]>,
}

impl BaseLedger {
    /// #115 0x447db40 / 0x4472ea0 on admitted (signed-range) amounts.
    /// Materialize even a zero movement. Report before replacing row+0x48.
    pub fn apply(&mut self, movement: Movement, overflow: impl FnOnce()) {
        let (key, units) = match movement {
            Movement::Debit(key, units) | Movement::Credit(key, units) => (key, units),
        };
        let units = i64::try_from(units).expect("admitted amount");
        let row = self.rows.entry(key).or_default();
        self.members.insert(key);
        let change = match movement {
            Movement::Debit(..) => -units,
            Movement::Credit(..) => units,
        };
        row.start = row.start.checked_add(change).unwrap_or_else(|| {
            overflow();
            row.start.saturating_add(change)
        });
    }
}

#[test]
fn same_base_row_saturates_before_credit() {
    let mut ledger = BaseLedger::default();
    let key = [9; 20];
    ledger.apply(Movement::Credit(key, 0), || unreachable!());
    assert!(ledger.members.contains(&key));
    ledger.rows.get_mut(&key).unwrap().start = i64::MIN;
    let mut reports = 0;
    ledger.apply(Movement::Debit(key, 1), || reports += 1);
    ledger.apply(Movement::Credit(key, 1), || reports += 1);
    assert_eq!((reports, ledger.rows[&key].start), (1, i64::MIN + 1));
}

#[derive(Debug, PartialEq, Eq)]
pub enum LedgerEvent {
    RowOverflow(Movement),
    Settlement(SettlementEvent),
}

/// Read-only inputs shared by admission and post-credit amount conversion.
pub struct LedgerInputs<'a> {
    pub held: amount::AmountIndex<'a, amount::HeldFallback>,
    pub third: amount::ThirdAmounts<'a>,
    pub parameters: &'a [[u64; 12]],
}

impl BaseLedger {
    /// A missing base contributes the empty default without materialization.
    pub fn amount(
        &self,
        key: [u8; 20],
        inputs: &LedgerInputs<'_>,
        mut report: impl FnMut(amount::IndexedOverflow),
    ) -> Result<i64, amount::BaseStop> {
        use amount::IndexedOverflow;
        let total = match self.rows.get(&key) {
            Some(row) => {
                row.convert_rows(inputs.parameters, |e| report(IndexedOverflow::Base(e)))?
                    .total
            }
            None => 0,
        };
        let held = inputs.held.lookup(&key).balances.held();
        Ok(inputs
            .third
            .finish(&key, total, held, |e| report(IndexedOverflow::Amount(e))))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapacityStop {
    Position(amount::BaseStop),
    RequirementOutOfRange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapacityOverflow {
    Position(amount::BaseOverflow),
    Difference,
}

impl BaseLedger {
    /// 0x446bdd0. The reserve is the separate owner+0xa8 lookup, not
    /// the held balance used by amount(). A true 0x421a520 predicate
    /// skips this lookup. Missing rows contribute zero without insertion.
    pub fn capacity(
        &self,
        source: [u8; 20],
        parameters: &[[u64; 12]],
        cap: u8,
        exempt: impl FnOnce([u8; 20]) -> bool,
        reserve: impl FnOnce([u8; 20]) -> Option<u64>,
        mut report: impl FnMut(CapacityOverflow),
    ) -> Result<u64, CapacityStop> {
        let difference = match self.rows.get(&source) {
            None => 0,
            Some(row) => {
                let sums = row
                    .source_rows(parameters, cap, |e| report(CapacityOverflow::Position(e)))
                    .map_err(CapacityStop::Position)?;
                let requirement =
                    i64::try_from(sums.reserve).map_err(|_| CapacityStop::RequirementOutOfRange)?;
                sums.total.checked_sub(requirement).unwrap_or_else(|| {
                    report(CapacityOverflow::Difference);
                    i64::MIN
                })
            }
        };
        let withheld = if exempt(source) {
            0
        } else {
            reserve(source).unwrap_or(0)
        };
        Ok((difference.max(0) as u64).saturating_sub(withheld))
    }
}

/// Diagnostics from the three stages of ledger-backed admission, in call order.
#[derive(Debug, PartialEq, Eq)]
pub enum LedgerAdmissionEvent {
    Amount([u8; 20], amount::IndexedOverflow),
    Guard(AdmissionEvent),
    Capacity(CapacityOverflow),
}

impl<'a> Transfer<'a> {
    /// Read the vault and children from the same ledger as the source.
    /// Only a successful admission may proceed to Admitted::settle_ledger.
    /// The reserve lookup addresses the separate table at owner+0xa8.
    pub fn admit_ledger(
        self,
        map: &BTreeMap<[u8; 20], Value>,
        ledger: &BaseLedger,
        inputs: &LedgerInputs<'_>,
        cap: u8,
        reserve: impl FnOnce([u8; 20]) -> Option<u64>,
        report: impl FnMut(LedgerAdmissionEvent),
    ) -> Result<Admitted<'a>, AdmissionStop<CapacityStop>> {
        use LedgerAdmissionEvent::*;
        // The three callbacks run sequentially and share the diagnostic sink.
        let report = std::cell::RefCell::new(report);
        self.admit_by_address(
            map,
            |key| {
                ledger
                    .amount(key, inputs, |e| report.borrow_mut()(Amount(key, e)))
                    .map_err(CapacityStop::Position)
            },
            |source| {
                ledger.capacity(
                    source,
                    inputs.parameters,
                    cap,
                    |key| reserve_exempt(&key),
                    reserve,
                    |e| report.borrow_mut()(Capacity(e)),
                )
            },
            |e| report.borrow_mut()(Guard(e)),
        )
    }
}

impl<'a> Transfer<'a> {
    /// #115 0x44aec00 -> 0x446bdd0. Keep the reserve probe lazy so that
    /// earlier stops and exempt sources never inspect its buckets.
    pub fn admit_indexed(
        self,
        map: &BTreeMap<[u8; 20], Value>,
        ledger: &BaseLedger,
        inputs: &LedgerInputs<'_>,
        cap: u8,
        reserves: &amount::ReserveIndex<'_>,
        report: impl FnMut(LedgerAdmissionEvent),
    ) -> Result<Admitted<'a>, AdmissionStop<CapacityStop>> {
        self.admit_ledger(
            map,
            ledger,
            inputs,
            cap,
            |key| reserves.lookup(&key),
            report,
        )
    }
}

/// Mutable state shared by the admission and settlement phases of 0x44ae810.
pub struct TransferState<'a> {
    pub balance: &'a mut i64,
    pub ledger: &'a mut BaseLedger,
    pub weights: &'a mut BTreeMap<[u8; 20], Value>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TransferEvent {
    Admission(LedgerAdmissionEvent),
    Settlement(LedgerEvent),
}

/// Paths that do not return a tagged result to the caller.
#[derive(Debug, PartialEq, Eq)]
pub enum TransferStop {
    Admission(CapacityStop),
    NegativeAmount,
    AfterCredit(amount::BaseStop),
}

impl Transfer<'_> {
    /// Write the observed output prefix. Rejections leave the amount and
    /// bytes beyond the reason intact. Stops leave the whole prefix intact,
    /// even if settlement already changed the ledger.
    pub fn execute_indexed(
        self,
        state: TransferState<'_>,
        inputs: &LedgerInputs<'_>,
        cap: u8,
        reserves: &amount::ReserveIndex<'_>,
        aux: [u8; 12],
        output: &mut [u8; 36],
        mut report: impl FnMut(TransferEvent),
    ) -> Result<(), TransferStop> {
        let vault = self.vault;
        let admission =
            self.admit_indexed(state.weights, state.ledger, inputs, cap, reserves, |e| {
                report(TransferEvent::Admission(e))
            });
        let admitted = match admission {
            Ok(token) => token,
            Err(AdmissionStop::Rejected(reason)) => {
                output[16..18].copy_from_slice(&reason.to_le_bytes());
                output[..8].copy_from_slice(&0x8000_0000_0000_0019u64.to_le_bytes());
                return Ok(());
            }
            Err(AdmissionStop::NegativeAmountPanic) => return Err(TransferStop::NegativeAmount),
            Err(AdmissionStop::Lookup(stop)) => return Err(TransferStop::Admission(stop)),
        };
        let amount = admitted
            .settle_ledger(
                state.balance,
                state.ledger,
                inputs,
                state.weights,
                aux,
                |e| report(TransferEvent::Settlement(e)),
            )
            .map_err(TransferStop::AfterCredit)?;
        output[16..].copy_from_slice(&vault);
        output[..8].copy_from_slice(&0x8000_0000_0000_0004u64.to_le_bytes());
        output[8..16].copy_from_slice(&amount.to_le_bytes());
        Ok(())
    }
}

/// Membership decision before the row write in #115 debit and credit.
/// A vacant leaf identifies the insertion arguments to 0x3708fc0.
#[derive(Debug, Eq, PartialEq)]
pub enum MembershipSite {
    Empty,
    Present,
    Vacant { leaf: u64, slot: usize },
}

impl Movement {
    /// Search an admitted movement's packed membership tree at ledger+0x128.
    /// The resolver maps captured node addresses to detached slices. Requires
    /// sorted keys and a consistent height. None denotes missing/invalid storage.
    pub fn membership_site<'a>(
        self,
        ledger: &[u8],
        mut resolve: impl FnMut(u64) -> Option<&'a [u8]>,
    ) -> Option<MembershipSite> {
        fn word(bytes: &[u8], offset: usize) -> Option<u64> {
            Some(u64::from_le_bytes(
                bytes.get(offset..offset + 8)?.try_into().ok()?,
            ))
        }
        let (Self::Debit(key, _) | Self::Credit(key, _)) = self;
        let mut ptr = word(ledger, 0x128)?;
        if ptr == 0 {
            return Some(MembershipSite::Empty);
        }
        let mut height = word(ledger, 0x130)?;
        // A valid B-tree (B = 6) with u64 length cannot reach 64 levels.
        if height >= 64 {
            return None;
        }
        let mut expected_parent = 0u64;
        let mut expected_slot = 0usize;
        loop {
            let node = resolve(ptr)?;
            if word(node, 0)? != expected_parent {
                return None;
            }
            if expected_parent != 0 {
                let parent_idx =
                    u16::from_le_bytes(node.get(0xe4..0xe6)?.try_into().ok()?) as usize;
                if parent_idx != expected_slot {
                    return None;
                }
            }
            let count = u16::from_le_bytes(node.get(0xe6..0xe8)?.try_into().ok()?) as usize;
            // Eleven keys fit between the parent pointer and parent index.
            if count > 11 {
                return None;
            }
            let mut slot = 0;
            for candidate in node[8..8 + count * 20].chunks_exact(20) {
                match key.as_slice().cmp(candidate) {
                    std::cmp::Ordering::Equal => return Some(MembershipSite::Present),
                    std::cmp::Ordering::Less => break,
                    std::cmp::Ordering::Greater => slot += 1,
                }
            }
            if height == 0 {
                return Some(MembershipSite::Vacant { leaf: ptr, slot });
            }
            expected_parent = ptr;
            expected_slot = slot;
            ptr = word(node, 0xe8 + slot * 8)?;
            if ptr == 0 {
                return None;
            }
            height -= 1;
        }
    }
}
