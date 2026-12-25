//! Named Locus children 4 and 12. The #115 writers iterate `ust` in
//! insertion order and `vlt` in outer-address order. See
//! RE-009-node115-abci-accounts-checkpoint for both field replays.
use std::collections::BTreeSet;

use super::super::state_guards::GuardError;
use super::super::state_maps::UserMap;
use super::super::state_records::Value;
use super::super::state_scalars::{Cursor, duration_ok};
pub use super::super::state_ust::Ust;
use super::super::state_ust::{Abstraction, Side, Signed, UstRow};
use super::super::state_vaults::{VaultLockups, encode_checkpoint_vaults};
use super::wire::{self, Encode, Writer};

impl Encode for Signed {
    // Both C and P reach 0x4e386d0. Positive values use unsigned markers.
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        let (marker, start) = match self.0 {
            0.. => return (self.0 as u64).encode(w),
            -32..=-1 => {
                w.0.push(self.0 as u8);
                return Ok(());
            }
            -128..=-33 => (0xd0, 7),
            -32768..=-129 => (0xd1, 6),
            -2147483648..=-32769 => (0xd2, 4),
            _ => (0xd3, 0),
        };
        w.0.push(marker);
        w.0.extend_from_slice(&self.0.to_be_bytes()[start..]);
        Ok(())
    }
}

impl Encode for UstRow {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        // 0x54a88c5 compares all three words to the packed Unix epoch.
        let epoch = self.t.date.packed == 0x00f6_401a
            && self.t.seconds_of_day == 0
            && self.t.nanoseconds == 0;
        let abstraction = match self.a {
            Abstraction::Default => None,
            Abstraction::Disabled => Some("i"),
            Abstraction::Z => Some("z"),
            Abstraction::UnifiedAccount => Some("u"),
            Abstraction::PortfolioMargin => Some("p"),
        };
        let side = self.s.map(|s| match s {
            Side::S => "s",
            Side::V => "v",
        });
        w.sparse([
            ("ln", (self.ln.0 != 0).then_some(&self.ln.0)),
            ("R", (self.upper_r != 0).then_some(&self.upper_r)),
            ("C", (self.c.0 != 0).then_some(&self.c)),
            ("P", (self.p.0 != 0).then_some(&self.p)),
            ("t", (!epoch).then_some(&self.t)),
            ("no", (self.no != 0).then_some(&self.no)),
            ("f", self.f.0.then_some(&self.f.0)),
            ("r", (self.r != 0).then_some(&self.r)),
            ("a", abstraction.as_ref().map(|s| s as &dyn Encode)),
            ("s", side.as_ref().map(|s| s as &dyn Encode)),
        ])
    }
}

impl Encode for Ust {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        // The reader checks duplicates immediately after each row. Protect
        // the same invariant when a caller has modified the public vector.
        let mut seen = BTreeSet::new();
        if self.rows.iter().any(|(user, _)| !seen.insert(user)) {
            return Err(());
        }
        self.rows.encode(w)
    }
}

/// Locus.vlt. Each outer user key is independent of the Vault's vault_user.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Vaults(pub UserMap<VaultLockups>);

impl Value for Vaults {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        UserMap::read(c, byte).map(Self)
    }
}

impl Encode for Vaults {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        // The low-level Vault writer preserves arbitrary float bits. Keep
        // caller edits within the duration domain accepted by the reader.
        if self.0.values().any(|v| !duration_ok(v.lockup_duration.0)) {
            return Err(());
        }
        w.0.extend(encode_checkpoint_vaults(&self.0).map_err(|_| ())?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::state_records::User;
    use super::super::super::state_scalars::{ScalarError, Unexpected};
    use super::super::super::state_vaults::{VaultRelationship, VaultStatus};
    use super::*;

    macro_rules! fixture {
        ($file:literal) => {
            include_bytes!(concat!(
                "../../../../../research/work-items/RE-009-node115-abci-accounts-checkpoint/",
                $file
            ))
        };
    }

    fn read<T: Value>(bytes: &[u8]) -> T {
        let mut c = Cursor { bytes, at: 0 };
        let value = T::read(&mut c, None).unwrap();
        assert_eq!(c.at, bytes.len());
        value
    }

    fn write<T: Encode>(value: &T) -> Vec<u8> {
        let mut bytes = Vec::new();
        value.encode(&mut Writer(&mut bytes)).unwrap();
        bytes
    }

    fn rejected<T: Value>(bytes: &[u8]) {
        let mut c = Cursor { bytes, at: 0 };
        assert!(T::read(&mut c, None).is_err(), "accepted {bytes:02x?}");
    }

    fn round_trip<T: Value + Encode>(bytes: &[u8]) -> T {
        let value = read::<T>(bytes);
        assert_eq!(write(&value), bytes);
        for end in 0..bytes.len() {
            rejected::<T>(&bytes[..end]);
        }
        value
    }

    fn hex(input: &str) -> Vec<u8> {
        assert!(input.len().is_multiple_of(2));
        (0..input.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&input[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn interpreted_inputs_normalize_to_both_writers() {
        let rows = std::str::from_utf8(fixture!("replay.tsv")).unwrap();
        let mut count = 0;
        for line in rows.lines().skip(1) {
            let r: Vec<_> = line.split('\t').collect();
            let (raw, expected, bad) = (hex(r[4]), hex(r[5]), hex(r[6]));
            assert_ne!(raw, expected);
            match r[2] {
                "4" => {
                    assert_eq!(write(&read::<Ust>(&raw)), expected);
                    rejected::<Ust>(&bad);
                }
                "12" => {
                    assert_eq!(write(&read::<Vaults>(&raw)), expected);
                    rejected::<Vaults>(&bad);
                }
                _ => panic!("unknown Locus index"),
            }
            count += 1;
        }
        assert_eq!(count, 4);
    }

    #[test]
    fn interpreted_boundaries_and_nested_refusals() {
        let rows = std::str::from_utf8(fixture!("boundaries.tsv")).unwrap();
        let mut counts = [0, 0];
        for line in rows.lines().skip(1) {
            let r: Vec<_> = line.split('\t').collect();
            assert_eq!(r.len(), 7);
            let raw = hex(r[5]);
            counts[usize::from(r[2] == "1")] += 1;
            match (r[0], r[2], r[4], r[6]) {
                ("4", "1", "-", encoded) => {
                    let expected = hex(encoded);
                    let value = read::<Ust>(&raw);
                    assert_eq!(write(&value), expected, "{}", r[1]);
                    assert_eq!(value, read::<Ust>(&expected));
                }
                ("12", "1", "-", encoded) => {
                    let expected = hex(encoded);
                    let value = read::<Vaults>(&raw);
                    assert_eq!(write(&value), expected, "{}", r[1]);
                    assert_eq!(value, read::<Vaults>(&expected));
                }
                ("4", "0", "6", "-") if r[1] == "duplicate-then-nil" => {
                    let mut c = Cursor { bytes: &raw, at: 0 };
                    assert_eq!(Ust::read(&mut c, None), Err(GuardError::DuplicateKey));
                    assert_eq!(raw.len() - c.at, 24);
                }
                ("12", "0", "6", "-") if r[1] == "duplicate-then-nil" => {
                    let mut c = Cursor { bytes: &raw, at: 0 };
                    let error = Vaults::read(&mut c, None).unwrap_err();
                    assert_eq!(
                        error,
                        GuardError::Scalar(ScalarError::InvalidType(Unexpected::Unit))
                    );
                }
                ("4", "0", "6", "-") => rejected::<Ust>(&raw),
                ("12", "0", "6", "-") => rejected::<Vaults>(&raw),
                _ => panic!("unknown index or outcome"),
            }
        }
        assert_eq!(counts, [19, 8]);
    }

    #[test]
    fn ust_keeps_insertion_order_and_suppresses_only_defaults() {
        let bytes = fixture!("populated-locus-4.rmp");
        let mut ust = round_trip::<Ust>(bytes);
        let alternate = round_trip::<Ust>(fixture!("alternate-locus-4.rmp"));
        assert_eq!(
            ust.rows.iter().map(|r| r.0.0[0]).collect::<Vec<_>>(),
            [0xf0, 12, 0x72]
        );
        let row = &ust.rows[0].1;
        assert_eq!((row.ln.0, row.upper_r, row.r), (u64::MAX, 128, 1 << 32));
        assert_eq!((row.c.0, row.p.0), (i64::MIN, i64::MAX));
        assert_eq!((row.a, row.s), (Abstraction::Disabled, Some(Side::V)));
        assert_eq!(ust.rows[1].1.a, Abstraction::PortfolioMargin);
        assert_eq!(ust.rows[1].1.t.nanoseconds, 1_123_456_789);
        assert_eq!(write(&ust.rows[2].1), [0x80]);
        assert_eq!(alternate.rows[0].1.t.nanoseconds, 1);
        assert_eq!(alternate.rows[0].1.a, Abstraction::Z);
        assert_eq!(alternate.rows[1].1.a, Abstraction::UnifiedAccount);

        ust.rows.swap(0, 1);
        assert_ne!(write(&ust), bytes);
        ust.rows[1].1.c.0 = 0;
        ust.rows[0].1.s = None;
        assert_eq!(read::<Ust>(&write(&ust)), ust);
        ust.rows.push(ust.rows[0].clone());
        assert!(ust.encode(&mut Writer(&mut Vec::new())).is_err());
    }

    #[test]
    fn vaults_sort_outer_keys_and_preserve_relationships_and_follower_bits() {
        let bytes = fixture!("populated-locus-12.rmp");
        let mut vaults = round_trip::<Vaults>(bytes);
        let alternate = round_trip::<Vaults>(fixture!("alternate-locus-12.rmp"));
        let normal = &alternate.0[&User([0xab; 20])];
        assert!(normal.allow_deposits && !normal.always_close_on_withdraw);
        assert_eq!(normal.status, VaultStatus::D);
        assert_eq!(normal.lockup_duration.0, (-0.0f64).to_bits());
        assert_eq!(normal.relationship, VaultRelationship::Normal);
        assert_eq!(
            vaults.0[&User([4; 20])].relationship,
            VaultRelationship::Child
        );
        let key = User([0xda; 20]);
        let parent = vaults.0.get_mut(&key).unwrap();
        assert_eq!(parent.vault_user, User([0x33; 20]));
        assert_eq!(parent.status, VaultStatus::U);
        assert_eq!(
            parent.relationship,
            VaultRelationship::Parent {
                child_addresses: BTreeSet::from([User([3; 20]), User([9; 20])]),
            }
        );
        let follower = parent.user_states.get_mut(&User([0xde; 20])).unwrap();
        assert_eq!(follower.ownership.fraction.0, 0x7ff8_0000_0000_0081);
        assert_eq!(follower.net_ledger_change.0, i64::MIN);
        follower.net_ledger_change.0 = 0;
        parent.status = VaultStatus::D;
        let edited = write(&vaults);
        assert_ne!(edited, bytes);
        assert_eq!(read::<Vaults>(&edited), vaults);
        for bad in [-1.0, f64::INFINITY, f64::NAN] {
            vaults.0.get_mut(&key).unwrap().lockup_duration.0 = bad.to_bits();
            assert!(vaults.encode(&mut Writer(&mut Vec::new())).is_err());
        }
    }

    #[test]
    fn invalid_clock_edits_fail_before_emitting_an_unreadable_checkpoint() {
        let mut ust = read::<Ust>(fixture!("alternate-locus-4.rmp"));
        ust.rows[0].1.t.seconds_of_day = 86_400;
        assert!(ust.encode(&mut Writer(&mut Vec::new())).is_err());
        let mut vaults = read::<Vaults>(fixture!("alternate-locus-12.rmp"));
        vaults
            .0
            .values_mut()
            .next()
            .unwrap()
            .create_time
            .nanoseconds = 2_000_000_000;
        assert!(vaults.encode(&mut Writer(&mut Vec::new())).is_err());
    }
}
