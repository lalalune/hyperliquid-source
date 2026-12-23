//! #115 Vault MessagePack writers 0x28b9990 (owned) and 0x4d7ee30
//! (borrowed). See RE-010-node115-vault-withdrawal/vault-write.
use node115_checkpoint_clock_text::render_checkpoint_clock;

use super::super::state_maps::{UserMap, hex};
use super::{DateTime, User, VaultLockups, VaultRelationship, VaultStatus, append_lockup_duration};

/// Local limits when encoding a caller-constructed Vault.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VaultWriteError {
    LengthOverflow,
    InvalidClock,
}

/// Encode the 13 fields of a single persisted Vault. Use named mode for a
/// checkpoint. In positional mode #115 writes relationship arrays which
/// the Vault reader itself rejects, including a one-element `[normal]`.
pub fn encode_vault(vault: &VaultLockups, named: bool) -> Result<Vec<u8>, VaultWriteError> {
    let mut writer = Writer {
        bytes: Vec::new(),
        named,
    };
    writer.vault(vault)?;
    Ok(writer.bytes)
}

/// Encode the value of Locus.vlt for the named checkpoint callback.
/// Its enclosing writer supplies the key. Both state variants call
/// 0x5673e00, which emits a sorted array of address and Vault pairs.
/// See RE-010-node115-vault-withdrawal/vlt-write.
pub fn encode_checkpoint_vaults(
    vaults: &UserMap<VaultLockups>,
) -> Result<Vec<u8>, VaultWriteError> {
    let mut writer = Writer {
        bytes: Vec::new(),
        named: true,
    };
    writer.array(vaults.len())?;
    for (key, vault) in vaults {
        writer.bytes.push(0x92);
        writer.user(key);
        writer.vault(vault)?;
    }
    Ok(writer.bytes)
}

struct Writer {
    bytes: Vec<u8>,
    named: bool,
}

impl Writer {
    fn record(&mut self, count: u8) {
        self.bytes
            .push((if self.named { 0x80 } else { 0x90 }) | count);
    }

    fn field(&mut self, name: &'static str) {
        if self.named {
            // All Vault field names fit fixstr.
            debug_assert!(name.len() < 32);
            self.bytes.push(0xa0 | name.len() as u8);
            self.bytes.extend_from_slice(name.as_bytes());
        }
    }

    fn string(&mut self, value: &str) -> Result<(), VaultWriteError> {
        let n = u32::try_from(value.len()).map_err(|_| VaultWriteError::LengthOverflow)?;
        match n {
            0..=31 => self.bytes.push(0xa0 | n as u8),
            32..=255 => self.bytes.extend_from_slice(&[0xd9, n as u8]),
            256..=65535 => {
                self.bytes.push(0xda);
                self.bytes.extend_from_slice(&(n as u16).to_be_bytes());
            }
            _ => {
                self.bytes.push(0xdb);
                self.bytes.extend_from_slice(&n.to_be_bytes());
            }
        }
        self.bytes.extend_from_slice(value.as_bytes());
        Ok(())
    }

    fn array(&mut self, length: usize) -> Result<(), VaultWriteError> {
        let n = u32::try_from(length).map_err(|_| VaultWriteError::LengthOverflow)?;
        match n {
            0..=15 => self.bytes.push(0x90 | n as u8),
            16..=65535 => {
                self.bytes.push(0xdc);
                self.bytes.extend_from_slice(&(n as u16).to_be_bytes());
            }
            _ => {
                self.bytes.push(0xdd);
                self.bytes.extend_from_slice(&n.to_be_bytes());
            }
        }
        Ok(())
    }

    fn user(&mut self, user: &User) {
        self.bytes.extend_from_slice(b"\xd9\x2a0x");
        self.bytes.extend_from_slice(hex(&user.0).as_bytes());
    }

    fn clock(&mut self, value: &DateTime) -> Result<(), VaultWriteError> {
        let text = render_checkpoint_clock(
            value.date.packed as u32,
            value.seconds_of_day,
            value.nanoseconds,
        )
        .ok_or(VaultWriteError::InvalidClock)?;
        self.string(text.as_str())
    }

    fn float(&mut self, bits: u64) {
        self.bytes.push(0xcb);
        self.bytes.extend_from_slice(&bits.to_be_bytes());
    }

    fn unsigned(&mut self, n: u64) {
        let (marker, start) = match n {
            0..=127 => return self.bytes.push(n as u8),
            128..=255 => (0xcc, 7),
            256..=65535 => (0xcd, 6),
            65536..=0xffff_ffff => (0xce, 4),
            _ => (0xcf, 0),
        };
        self.bytes.push(marker);
        self.bytes.extend_from_slice(&n.to_be_bytes()[start..]);
    }

    fn signed(&mut self, n: i64) {
        let (marker, start) = match n {
            0.. => return self.unsigned(n as u64),
            -32..=-1 => return self.bytes.push(n as u8),
            -128..=-33 => (0xd0, 7),
            -32768..=-129 => (0xd1, 6),
            -2147483648..=-32769 => (0xd2, 4),
            _ => (0xd3, 0),
        };
        self.bytes.push(marker);
        self.bytes.extend_from_slice(&n.to_be_bytes()[start..]);
    }

    fn relationship(&mut self, relation: &VaultRelationship) -> Result<(), VaultWriteError> {
        self.record(if matches!(relation, VaultRelationship::Parent { .. }) {
            2
        } else {
            1
        });
        self.field("type");
        match relation {
            VaultRelationship::Normal => self.string("normal"),
            VaultRelationship::Child => self.string("child"),
            VaultRelationship::Parent { child_addresses } => {
                self.string("parent")?;
                self.field("data");
                self.record(1);
                self.field("childAddresses");
                self.array(child_addresses.len())?;
                for child in child_addresses {
                    self.user(child);
                }
                Ok(())
            }
        }
    }

    fn vault(&mut self, row: &VaultLockups) -> Result<(), VaultWriteError> {
        self.record(13);
        self.field("name");
        self.string(&row.name)?;
        self.field("description");
        self.string(&row.description)?;
        self.field("create_time");
        self.clock(&row.create_time)?;
        self.field("vault_user");
        self.user(&row.vault_user);
        self.field("leader");
        self.user(&row.leader);
        self.field("user_states");
        // Both configuration modes emit sorted pairs, including tree storage.
        self.array(row.user_states.len())?;
        for (key, follower) in &row.user_states {
            self.bytes.push(0x92);
            self.user(key);
            self.record(4);
            self.field("o");
            self.record(2);
            self.field("f");
            self.float(follower.ownership.fraction.0);
            self.field("b");
            self.unsigned(follower.ownership.basis.0);
            self.field("n");
            self.signed(follower.net_ledger_change.0);
            self.field("v");
            self.clock(&follower.vault_entry_time)?;
            self.field("l");
            self.clock(&follower.last_deposit_time)?;
        }
        self.field("leader_commission");
        self.float(row.leader_commission.0);
        self.field("is_closed");
        self.bytes.push(0xc2 | u8::from(row.is_closed));
        append_lockup_duration(
            &mut self.bytes,
            self.named,
            f64::from_bits(row.lockup_duration.0),
        );
        self.field("allow_deposits");
        self.bytes.push(0xc2 | u8::from(row.allow_deposits));
        self.field("relationship");
        self.relationship(&row.relationship)?;
        self.field("always_close_on_withdraw");
        self.bytes
            .push(0xc2 | u8::from(row.always_close_on_withdraw));
        self.field("s");
        self.string(match row.status {
            VaultStatus::D => "D",
            VaultStatus::U => "U",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn array_header_matches_57ceba0() {
        let mut writer = Writer {
            bytes: Vec::new(),
            named: true,
        };
        for (count, expected) in [
            (0, b"\x90".as_slice()),
            (15, b"\x9f"),
            (16, b"\xdc\x00\x10"),
            (65535, b"\xdc\xff\xff"),
            (65536, b"\xdd\x00\x01\x00\x00"),
            (u32::MAX as usize, b"\xdd\xff\xff\xff\xff"),
        ] {
            writer.bytes.clear();
            writer.array(count).unwrap();
            assert_eq!(writer.bytes, expected);
        }
        assert_eq!(
            writer.array(usize::MAX),
            Err(VaultWriteError::LengthOverflow)
        );
    }
}
