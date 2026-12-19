//! `print-address`, command tag 9 of node #115 (dispatch case `0x2ae5286`),
//! and the wallet loader it calls (`0x564a410`, `node/src/hl_node.rs:493-494`).
//! Evidence: research/work-items/RE-012-i11358-print-address.
//!
//! The target builds its wallet with k256 and tiny-keccak. This module uses
//! the vendored secp256k1 crate and the workspace Keccak-256. Both accept
//! the same secret scalars (1 to n-1) and give the same public key.

use std::fmt;
use std::sync::LazyLock;

use node115_base::limited_display::LimitedDisplay;
use secp256k1::{PublicKey, Secp256k1, SecretKey};

/// `rustc_hex::FromHexError` as read by its Debug body at `0x5c4d9b0`:
/// tag 0 holds a char at +4 and a byte index at +8, tag 1 has no payload.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FromHexError {
    InvalidHexCharacter(char, usize),
    InvalidHexLength,
}

impl fmt::Debug for FromHexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidHexCharacter(ch, idx) => write!(f, "Invalid character '{ch}' at position {idx}"),
            Self::InvalidHexLength => f.write_str("Invalid input length"),
        }
    }
}

/// `rustc_hex::FromHexIter::next` (`0x5c4dab0`). Tab, LF, CR and space
/// (mask `0x100002600`) are skipped. A character that is neither hex nor
/// skipped ends the iteration with its byte index. An odd count of hex
/// digits at the end gives `InvalidHexLength`.
struct FromHexIter<'a> {
    text: &'a str,
    pos: usize,
    done: bool,
}

impl Iterator for FromHexIter<'_> {
    type Item = Result<u8, FromHexError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let bytes = self.text.as_bytes();
        let mut value = 0u8;
        let mut digits = 0;
        while let Some(&byte) = bytes.get(self.pos) {
            let at = self.pos;
            self.pos += 1;
            let nibble = match byte {
                b'A'..=b'F' => byte - b'A' + 10,
                b'a'..=b'f' => byte - b'a' + 10,
                b'0'..=b'9' => byte - b'0',
                b'\t' | b'\n' | b'\r' | b' ' => continue,
                _ => {
                    self.done = true;
                    let ch = self.text[at..].chars().next().expect("index at a char boundary");
                    return Some(Err(FromHexError::InvalidHexCharacter(ch, at)));
                }
            };
            value = value << 4 | nibble;
            digits += 1;
            if digits == 2 {
                return Some(Ok(value));
            }
        }
        if digits != 0 {
            self.done = true;
            return Some(Err(FromHexError::InvalidHexLength));
        }
        None
    }
}

/// `<primitive_types::H256 as FromStr>::from_str` (`0x5bb89f0`): one leading
/// `0x` is removed (`cmp ecx, 0x7830`), then 32 bytes are read. A missing
/// byte or anything after the 32nd gives `InvalidHexLength`.
pub fn parse_h256(text: &str) -> Result<[u8; 32], FromHexError> {
    let text = text.strip_prefix("0x").unwrap_or(text);
    let mut iter = FromHexIter { text, pos: 0, done: false };
    let mut out = [0u8; 32];
    for byte in &mut out {
        *byte = iter.next().ok_or(FromHexError::InvalidHexLength)??;
    }
    if iter.next().is_some() {
        return Err(FromHexError::InvalidHexLength);
    }
    Ok(out)
}

/// The error of the key helper `0x1588690`: `anyhow!("invalid key")`.
pub struct InvalidKey;

impl fmt::Debug for InvalidKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid key")
    }
}

/// The address derivation `0x16a22e0`: the uncompressed point (tag 4)
/// without its tag, Keccak-256 (rate `0x88`, padding byte 1) of those 64
/// bytes, and bytes 12..32 of the digest.
pub fn secret_key_to_address(secret: &[u8; 32]) -> Result<[u8; 20], InvalidKey> {
    let secret = SecretKey::from_slice(secret).map_err(|_| InvalidKey)?;
    let point = PublicKey::from_secret_key(&Secp256k1::signing_only(), &secret).serialize_uncompressed();
    debug_assert_eq!(point[0], 4);
    let digest = action_wire::keccak256(&point[1..]);
    let mut address = [0u8; 20];
    address.copy_from_slice(&digest[12..]);
    Ok(address)
}

/// `0x564a410`, with its three panic messages. The target keeps the 0x78-byte
/// signing key and the address; `print-address` reads only the address
/// (wallet `+0x80`).
pub fn load_wallet(key: Option<&str>) -> [u8; 20] {
    load_signing_key(key).1
}

/// The same loader, keeping the signing key for `send-signed-action`.
pub fn load_signing_key(key: Option<&str>) -> ([u8; 32], [u8; 20]) {
    let key = key.expect("no wallet key provided");
    let key = parse_h256(key).expect("could not parse wallet key");
    let address = secret_key_to_address(&key).expect("invalid wallet key");
    (key, address)
}

/// `<H160 as Debug>::fmt` (`0x5bb78a0`), reached through `0x4301af0` and
/// `0x150d0c0`: `0x` and 40 lowercase hex digits.
pub struct AddressDebug(pub [u8; 20]);

impl fmt::Display for AddressDebug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("0x")?;
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// The second argument of the warning line (`0x15609d0`, a LazyLock
/// String). Its initializer is not recovered; the file name of the
/// executable is the model used by net-utils.
pub fn program_label() -> &'static str {
    static PROGRAM: LazyLock<String> = LazyLock::new(|| {
        std::env::current_exe()
            .ok()
            .and_then(|path| path.file_name().and_then(|name| name.to_str()).map(str::to_owned))
            .unwrap_or_default()
    });
    PROGRAM.as_str()
}

/// The text the case passes to `std::io::_print` (`0x5c9b830`) with the
/// template `0x43460d`, `"{} WARN >>> {} @@ {}\n\n"`. The time is a
/// `DelayedFormat` with `%Y-%m-%dT%H:%M:%S%.3fZ` (`0x605523`), the message
/// `LimitedDisplay(format_args!("{}", address))` (`0x2600610`, `0x43b857`).
pub fn print_address_line(time: impl fmt::Display, program: &str, address: [u8; 20]) -> String {
    format!(
        "{time} WARN >>> {program} @@ {}\n\n",
        LimitedDisplay(format_args!("{}", AddressDebug(address)))
    )
}

/// The whole case: load the wallet from `--key`, print one warning line on
/// standard output.
pub fn print_address(key: Option<&str>) {
    let address = load_wallet(key);
    let time = chrono::Utc::now().naive_utc().format("%Y-%m-%dT%H:%M:%S%.3fZ");
    print!("{}", print_address_line(time, program_label(), address));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(address: [u8; 20]) -> String {
        AddressDebug(address).to_string()
    }

    #[test]
    fn known_keys_give_their_addresses() {
        // Secret key 1: the generator point.
        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(hex(secret_key_to_address(&one).unwrap()), "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf");
        let key = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
        assert_eq!(hex(load_wallet(Some(key))), "0x2c7536e3605d9c16a7a3d7b1898e529396a65c23");
    }

    #[test]
    fn the_prefix_case_and_whitespace_follow_rustc_hex() {
        let plain = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
        let want = parse_h256(plain).unwrap();
        assert_eq!(parse_h256(&format!("0x{plain}")), Ok(want));
        assert_eq!(parse_h256(&plain.to_uppercase()), Ok(want));
        let spaced = format!("4c 08\t83\na6\r{}", &plain[8..]);
        assert_eq!(parse_h256(&spaced), Ok(want));
        assert_eq!(parse_h256(&format!("{plain} ")), Ok(want));
        // Only one lowercase prefix is removed.
        assert_eq!(parse_h256(&format!("0X{plain}")), Err(FromHexError::InvalidHexCharacter('X', 1)));
        assert_eq!(parse_h256(&format!("0x0x{plain}")), Err(FromHexError::InvalidHexCharacter('x', 1)));
        assert_eq!(parse_h256(&format!(" 0x{plain}")), Err(FromHexError::InvalidHexCharacter('x', 2)));
    }

    #[test]
    fn lengths_and_characters_are_rejected_as_in_the_target() {
        let plain = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
        assert_eq!(parse_h256(""), Err(FromHexError::InvalidHexLength));
        assert_eq!(parse_h256(&plain[..62]), Err(FromHexError::InvalidHexLength));
        assert_eq!(parse_h256(&plain[..63]), Err(FromHexError::InvalidHexLength));
        assert_eq!(parse_h256(&format!("{plain}0")), Err(FromHexError::InvalidHexLength));
        assert_eq!(parse_h256(&format!("{plain}00")), Err(FromHexError::InvalidHexLength));
        // An invalid character after the 32nd byte is also a length error.
        assert_eq!(parse_h256(&format!("{plain}zz")), Err(FromHexError::InvalidHexLength));
        assert_eq!(parse_h256(&format!("0x{}g{}", &plain[..5], &plain[6..])), Err(FromHexError::InvalidHexCharacter('g', 5)));
        assert_eq!(parse_h256("é"), Err(FromHexError::InvalidHexCharacter('é', 0)));
        assert_eq!(
            format!("{:?}", parse_h256("0xzz").unwrap_err()),
            "Invalid character 'z' at position 0"
        );
        assert_eq!(format!("{:?}", parse_h256("0x").unwrap_err()), "Invalid input length");
    }

    #[test]
    fn zero_and_the_group_order_are_invalid_keys() {
        assert!(secret_key_to_address(&[0; 32]).is_err());
        let n = parse_h256("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141").unwrap();
        assert!(secret_key_to_address(&n).is_err());
        let below = parse_h256("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140").unwrap();
        assert!(secret_key_to_address(&below).is_ok());
    }

    #[test]
    fn the_line_matches_the_target_template() {
        let mut address = [0u8; 20];
        address[0] = 0xab;
        address[19] = 0x01;
        assert_eq!(
            print_address_line("T", "hl-node", address),
            "T WARN >>> hl-node @@ 0xab00000000000000000000000000000000000001\n\n"
        );
    }

    #[test]
    #[should_panic(expected = "no wallet key provided")]
    fn a_missing_key_panics() {
        load_wallet(None);
    }

    #[test]
    #[should_panic(expected = "could not parse wallet key: Invalid input length")]
    fn a_short_key_panics() {
        load_wallet(Some("0xab"));
    }

    #[test]
    #[should_panic(expected = "invalid wallet key: invalid key")]
    fn a_zero_key_panics() {
        load_wallet(Some(&"0".repeat(64)));
    }
}
