//! Independently authored `#![forbid(unsafe_code)]` Rust reconstruction of node #115's
//! L1 validator-set registration handler and retired-signer state writer:
//! - `0x36c8a10..0x36c93b5` (`2,469 B`, slot `0x64e7868`, Action arm 16 `register_validator`)
//!   with its callees `0x1690c60`, `0x168d120`, `0x169bd50`, `0x44e67b0`, `0x5cda910`/`0x5cdad40`,
//!   `0x46e1cb0`, `0x1536a90`, `0x3cc8af0`, `0x39013b0`, `0x3bcbde0`, `0x3f1a200`, `0x3f1a830`.
//! - `0x3c36ba0..0x3c374dd` (`2,365 B`, `CStaking::retire_signer`) with its callees
//!   `0x370bed0`, `0x3db04c0`, `0x3904f30`, `0x455a9e0`, `0x3883600`, `0x4548f00`, `0x370d5e0`.
//!
//! Backed by `research/work-items/RE-008-i3928-register-validator-emulation-115`.

use std::collections::{BTreeMap, BTreeSet};

use crate::delegation::{StakingChain, TAG_ACTION_OK};
use crate::jailing::Address;
use crate::snapshot::ValidatorKey;
use crate::snapshot::history::StakeHistory;
use crate::snapshot::membership::StakeRow;
use crate::validator_lifecycle::{
    TAG_INVALID_VALIDATOR, TAG_VALIDATOR_ALREADY_REGISTERED, ValidatorLifecycleState,
};

/// Native error tag `0x07e` (126): `"Unable to recover signer."` (`0x46ef710` arm `0x46f1dd1`).
pub const TAG_UNABLE_TO_RECOVER_SIGNER: u16 = 0x07e;
/// Native error tag `0x09a` (154): `"Invalid signature when registering validator"` (`0x46f0037`).
pub const TAG_INVALID_VALIDATOR_REGISTRATION_SIGNATURE: u16 = 0x09a;
/// Native error tag `0x12e` (302): `"Signer does not match expected user"` (`0x46f1aae`).
pub const TAG_SIGNER_DOES_NOT_MATCH_EXPECTED_USER: u16 = 0x12e;

/// Message prefix formatted at `0x36c8dd3..0x36c8e1c` and ABI-encoded at `0x36c8e78..0x36c8eef`.
pub const VALIDATOR_JOIN_PREFIX: &str = "VALIDATOR_JOIN";
/// EIP-712 domain name constructed at `0x46e1cde` (`"Exchange"`).
pub const EIP712_DOMAIN_NAME: &str = "Exchange";
/// EIP-712 domain version constructed at `0x46e1d02` (`"1"`).
pub const EIP712_DOMAIN_VERSION: &str = "1";
/// EIP-712 domain chain ID stored at `0x36c9092` (`0x539` = 1337).
pub const EIP712_DOMAIN_CHAIN_ID: u64 = 1_337;
/// Initial self-stake written for `hot_user` at `0x36c9288` (`edx = 1` -> `0x39013b0`).
pub const INITIAL_VALIDATOR_STAKE: u64 = 1;

/// `L1Map` BTree -> Ring demotion threshold (`cmp rax, 0x20; setb` at `0x3cc8b1e` and `0x3c36df1`).
pub const L1_MAP_DEMOTE_THRESHOLD: usize = 32;
/// `L1Map` Ring -> BTree promotion threshold on miss (`cmp [r15+0x18], 0x3f; jbe` at `0x3cc8bf2`,
/// `cmp rsi, 0x40; setae` at `0x3c37067`).
pub const L1_MAP_PROMOTE_THRESHOLD: usize = 64;

/// Backing storage representation of `#115`'s hybrid `L1Map<K, V>`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum L1MapForm {
    #[default]
    Ring,
    Tree,
}

impl L1MapForm {
    /// Applies the exact `#115` `L1Map` transition executed by `0x3cc8af0` (`Staking + 0x20`)
    /// and `0x3c36ba0` (`CStaking + 0x1e8`) prior to lookup/insert:
    /// 1. If `Tree` and `len < 32`, demote to `Ring`.
    /// 2. If `Ring`, key is absent (`!key_present`), and `len >= 64`, promote to `Tree`.
    ///    An existing-key hit never promotes, even when `len >= 64`.
    pub fn apply_entry_transition(&mut self, len: usize, key_present: bool) {
        if *self == Self::Tree && len < L1_MAP_DEMOTE_THRESHOLD {
            *self = Self::Ring;
        }
        if *self == Self::Ring && !key_present && len >= L1_MAP_PROMOTE_THRESHOLD {
            *self = Self::Tree;
        }
    }
}

/// Ethereum ECDSA signature layout passed at `action + 0x60..0xa8` to `0x36c8a10` / `0x1536a90`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EthSignature {
    /// Big-endian 32-byte `r` component.
    pub r: [u8; 32],
    /// Big-endian 32-byte `s` component.
    pub s: [u8; 32],
    /// Recovery selector word (note: `0x1536abe` reads only the low byte `v as u8`).
    pub v: u64,
}

impl EthSignature {
    /// Decodes the native little-endian `U256` limbs (`[u64; 4]`) layout at `action + 0x60..0xa8`.
    pub fn from_native_le(r_le: [u8; 32], s_le: [u8; 32], v: u64) -> Self {
        let mut r = r_le;
        let mut s = s_le;
        r.reverse();
        s.reverse();
        Self { r, s, v }
    }
}

/// Action payload passed via `rcx` (`0xc4` bytes) to `0x36c8a10`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisterValidatorAction {
    /// `rcx + 0x00..0x40`: Ed25519 signature over `format!("VALIDATOR_JOIN{nonce}")`.
    pub validator_signature: [u8; 64],
    /// `rcx + 0x40..0x60`: 32-byte Ed25519 compressed public key (`ValidatorKey`).
    pub validator_key: ValidatorKey,
    /// `rcx + 0x60..0xa8`: Ethereum signature over the EIP-712 `Agent` digest.
    pub cold_user_signature: EthSignature,
    /// `rcx + 0xa8..0xb0`: registration nonce.
    pub nonce: u64,
    /// `rcx + 0xb0..0xc4`: expected 20-byte Ethereum cold user address.
    pub cold_user: Address,
}

/// Exact error outcomes of `0x36c8a10..0x36c93b5`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegisterValidatorError {
    /// Status `0x98`: `validator_key` not present in `allowlist` (`self + 0x68`).
    NotAllowlisted,
    /// Status `0x98`: `validator_key` failed Curve25519 Edwards decompression (`0x1690c60`).
    InvalidValidatorKey,
    /// Status `0x9a`: Ed25519 signature verification failed (`0x169bd50`, return byte `!= 4`).
    InvalidRegistrationSignature,
    /// Status `0x7e`: EIP-712 encoding (`0x46e1cb0`) or ECDSA recovery (`0x1536a90`) failed.
    UnableToRecoverSigner,
    /// Status `0x12e`: recovered ECDSA address does not equal `action.cold_user` (`0x36c91f1`).
    SignerMismatch {
        recovered: Address,
        expected: Address,
    },
    /// Status `0x97`: `validator_key` already registered in `self + 0x20` (`0x36c923f`).
    ValidatorAlreadyRegistered,
}

impl RegisterValidatorError {
    pub const fn native_tag(self) -> u16 {
        match self {
            Self::NotAllowlisted | Self::InvalidValidatorKey => TAG_INVALID_VALIDATOR,
            Self::InvalidRegistrationSignature => TAG_INVALID_VALIDATOR_REGISTRATION_SIGNATURE,
            Self::UnableToRecoverSigner => TAG_UNABLE_TO_RECOVER_SIGNER,
            Self::SignerMismatch { .. } => TAG_SIGNER_DOES_NOT_MATCH_EXPECTED_USER,
            Self::ValidatorAlreadyRegistered => TAG_VALIDATOR_ALREADY_REGISTERED,
        }
    }
}

/// Value stored in `Staking + 0x20` (`0x48` bytes: `L1Map<Address, u64>`, `hot_user`, `cold_user`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegisteredValidatorState {
    pub stakes: BTreeMap<Address, u64>,
    pub hot_user: Address,
    pub cold_user: Address,
}

/// State slice of `Staking` (`Exchange + 0x3f08`) accessed by `0x36c8a10`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ValidatorRegistryState {
    /// `Staking + 0x68`: allowlisted 32-byte validator public keys (`BTreeSet<ValidatorKey>`).
    pub allowlist: BTreeSet<ValidatorKey>,
    /// `Staking + 0x20`: registered validator states (`L1Map<ValidatorKey, ValidatorState>`).
    pub validators: BTreeMap<ValidatorKey, RegisteredValidatorState>,
    /// Backing `L1Map` representation of `Staking + 0x20`.
    pub map_form: L1MapForm,
}

impl ValidatorRegistryState {
    /// Reconstructs `0x36c8a10..0x36c93b5` (`Staking::register_validator`, slot `0x64e7868`).
    pub fn register_validator(
        &mut self,
        hot_user: Address,
        action: &RegisterValidatorAction,
        chain: StakingChain,
    ) -> Result<(), RegisterValidatorError> {
        if !self.allowlist.contains(&action.validator_key) {
            return Err(RegisterValidatorError::NotAllowlisted);
        }
        if !ed25519_decompress_pubkey(&action.validator_key) {
            return Err(RegisterValidatorError::InvalidValidatorKey);
        }
        let msg = format!("{VALIDATOR_JOIN_PREFIX}{}", action.nonce);
        if !ed25519_verify_cofactored(
            &action.validator_key,
            &action.validator_signature,
            msg.as_bytes(),
        ) {
            return Err(RegisterValidatorError::InvalidRegistrationSignature);
        }
        let digest = validator_join_eip712_digest(&action.validator_key, action.nonce, chain);
        let recovered = ecrecover_eth_address(&action.cold_user_signature, &digest)
            .ok_or(RegisterValidatorError::UnableToRecoverSigner)?;
        if recovered != action.cold_user {
            return Err(RegisterValidatorError::SignerMismatch {
                recovered,
                expected: action.cold_user,
            });
        }
        // `0x3cc8af0` (L1Map::entry) runs demotion (< 32) before checking occupied/vacant,
        // and promotes (>= 64) only on a miss.
        let present = self.validators.contains_key(&action.validator_key);
        self.map_form
            .apply_entry_transition(self.validators.len(), present);
        if present {
            return Err(RegisterValidatorError::ValidatorAlreadyRegistered);
        }
        let mut stakes = BTreeMap::new();
        stakes.insert(hot_user, INITIAL_VALIDATOR_STAKE);
        self.validators.insert(
            action.validator_key,
            RegisteredValidatorState {
                stakes,
                hot_user,
                cold_user: action.cold_user,
            },
        );
        Ok(())
    }

    /// Returns the native `u16` status tag (`0x1a2` on success, error tag on failure).
    pub fn register_validator_status(
        &mut self,
        hot_user: Address,
        action: &RegisterValidatorAction,
        chain: StakingChain,
    ) -> u16 {
        match self.register_validator(hot_user, action, chain) {
            Ok(()) => TAG_ACTION_OK,
            Err(err) => err.native_tag(),
        }
    }

    /// Sum of all recorded validator stakes (each successful registration adds `1` for `hot_user`).
    pub fn total_stake(&self) -> u64 {
        self.validators
            .values()
            .flat_map(|v| v.stakes.values().copied())
            .fold(0u64, u64::saturating_add)
    }
}

/// Standalone model of `0x3c36ba0..0x3c374dd` (`CStaking::retire_signer`) tracking both
/// `ValidatorLifecycleState` mutations (`+0x180`, `+0x1e8`) and `+0x1e8`'s `L1MapForm`.
pub fn apply_retire_signer(
    state: &mut ValidatorLifecycleState,
    retired_map_form: &mut L1MapForm,
    signer: Address,
    owner: Address,
    history: Option<&StakeHistory<StakeRow>>,
) {
    let key_present = state.retired_signers.contains(&signer);
    retired_map_form.apply_entry_transition(state.retired_signers.len(), key_present);
    state.retire_signer_with_history(signer, owner, history);
}

// ============================================================================
// Pure-Rust `#115`-exact codecs and cryptographic primitives (zero dependencies)
// ============================================================================

/// Exact `ethabi::encode(&[FixedBytes(validator_key), String("VALIDATOR_JOIN"), Uint(nonce)])`
/// executed by `0x44e67b0` -> `0x169e350`.
pub fn encode_validator_join_abi(validator_key: &ValidatorKey, nonce: u64) -> [u8; 160] {
    let mut out = [0u8; 160];
    // Word 0: FixedBytes(32) = validator_key
    out[0..32].copy_from_slice(validator_key);
    // Word 1: offset to dynamic string tail = 0x60 (96 bytes)
    out[63] = 0x60;
    // Word 2: Uint(nonce) big-endian u256
    out[88..96].copy_from_slice(&nonce.to_be_bytes());
    // Word 3: string length = 14 (0x0e)
    let prefix = VALIDATOR_JOIN_PREFIX.as_bytes();
    out[127] = prefix.len() as u8;
    // Word 4: "VALIDATOR_JOIN" right-padded with zeros to 32 bytes
    out[128..128 + prefix.len()].copy_from_slice(prefix);
    out
}

/// Computes `connection_id = keccak256(encode_validator_join_abi(validator_key, nonce))`
/// matching `0x36c8eef..0x36c8ff7`.
pub fn validator_join_connection_id(validator_key: &ValidatorKey, nonce: u64) -> [u8; 32] {
    keccak256(&encode_validator_join_abi(validator_key, nonce))
}

/// EIP-712 `Agent.source` byte selected at `0x36c9027..0x36c9033`:
/// `"a"` for `StakingChain::Mainnet` (`3`), `"b"` for `Local` (`0`), `Sandbox` (`1`), `Testnet` (`2`).
pub const fn eip712_agent_source(chain: StakingChain) -> &'static str {
    match chain {
        StakingChain::Mainnet => "a",
        StakingChain::Local | StakingChain::Sandbox | StakingChain::Testnet => "b",
    }
}

/// Computes the exact EIP-712 signing digest produced by `0x46e1cb0` for
/// `Agent { source: "a"|"b", connection_id }` under domain
/// `{ name: "Exchange", version: "1", chainId: 1337, verifyingContract: 0x00..00 }`.
pub fn validator_join_eip712_digest(
    validator_key: &ValidatorKey,
    nonce: u64,
    chain: StakingChain,
) -> [u8; 32] {
    let domain_type_hash = keccak256(
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    );
    let name_hash = keccak256(EIP712_DOMAIN_NAME.as_bytes());
    let version_hash = keccak256(EIP712_DOMAIN_VERSION.as_bytes());
    let mut domain_buf = [0u8; 160];
    domain_buf[0..32].copy_from_slice(&domain_type_hash);
    domain_buf[32..64].copy_from_slice(&name_hash);
    domain_buf[64..96].copy_from_slice(&version_hash);
    domain_buf[120..128].copy_from_slice(&EIP712_DOMAIN_CHAIN_ID.to_be_bytes());
    // bytes 128..160 remain 0 (verifyingContract = Address::zero())
    let domain_separator = keccak256(&domain_buf);

    let agent_type_hash = keccak256(b"Agent(string source,bytes32 connectionId)");
    let source_hash = keccak256(eip712_agent_source(chain).as_bytes());
    let connection_id = validator_join_connection_id(validator_key, nonce);
    let mut struct_buf = [0u8; 96];
    struct_buf[0..32].copy_from_slice(&agent_type_hash);
    struct_buf[32..64].copy_from_slice(&source_hash);
    struct_buf[64..96].copy_from_slice(&connection_id);
    let struct_hash = keccak256(&struct_buf);

    let mut payload = [0u8; 66];
    payload[0] = 0x19;
    payload[1] = 0x01;
    payload[2..34].copy_from_slice(&domain_separator);
    payload[34..66].copy_from_slice(&struct_hash);
    keccak256(&payload)
}

/// Exact Ethereum `v` normalization in `0x1536abe..0x1536b5f`:
/// reads only the low byte `v as u8`, maps `0 | 27 -> 0`, `1 | 28 -> 1`,
/// rejects `2..=26 | 29..=34`, and maps `>= 35` to `(!v_byte) & 1`.
pub const fn normalize_recovery_id(v: u64) -> Option<u8> {
    let b = v as u8;
    match b {
        0 | 27 => Some(0),
        1 | 28 => Some(1),
        2..=26 | 29..=34 => None,
        _ => Some((!b) & 1),
    }
}

/// Keccak-256 (rate 136 bytes, domain pad `0x01`, matching `0x5cda910` + `0x5cdad40`).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808a,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808b,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008a,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000a,
        0x0000_0000_8000_808b,
        0x8000_0000_0000_008b,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800a,
        0x8000_0000_8000_000a,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    const RHO: [[u32; 5]; 5] = [
        [0, 36, 3, 41, 18],
        [1, 44, 10, 45, 2],
        [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56],
        [27, 20, 39, 8, 14],
    ];
    const RATE: usize = 136;

    let mut st = [0u64; 25];
    let mut padded = Vec::with_capacity(((data.len() / RATE) + 1) * RATE);
    padded.extend_from_slice(data);
    padded.push(0x01);
    while !padded.len().is_multiple_of(RATE) {
        padded.push(0);
    }
    if let Some(last) = padded.last_mut() {
        *last |= 0x80;
    }

    for block in padded.chunks_exact(RATE) {
        for (i, word) in block.chunks_exact(8).enumerate() {
            st[i] ^= u64::from_le_bytes(word.try_into().unwrap());
        }
        for &rc in &RC {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
            }
            let mut d = [0u64; 5];
            for x in 0..5 {
                d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            }
            for (i, lane) in st.iter_mut().enumerate() {
                *lane ^= d[i % 5];
            }
            let mut b = [0u64; 25];
            for x in 0..5 {
                for y in 0..5 {
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = st[x + 5 * y].rotate_left(RHO[x][y]);
                }
            }
            for x in 0..5 {
                for y in 0..5 {
                    st[x + 5 * y] =
                        b[x + 5 * y] ^ ((!b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y]);
                }
            }
            st[0] ^= rc;
        }
    }

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&st[i].to_le_bytes());
    }
    out
}

/// SHA-512 (FIPS 180-4, matching `0x5c5f540` + `0x5c5f7b0`).
pub fn sha512(data: &[u8]) -> [u8; 64] {
    const K: [u64; 80] = [
        0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd, 0xb5c0_fbcf_ec4d_3b2f, 0xe9b5_dba5_8189_dbbc,
        0x3956_c25b_f348_b538, 0x59f1_11f1_b605_d019, 0x923f_82a4_af19_4f9b, 0xab1c_5ed5_da6d_8118,
        0xd807_aa98_a303_0242, 0x1283_5b01_4570_6fbe, 0x2431_85be_4ee4_b28c, 0x550c_7dc3_d5ff_b4e2,
        0x72be_5d74_f27b_896f, 0x80de_b1fe_3b16_96b1, 0x9bdc_06a7_25c7_1235, 0xc19b_f174_cf69_2694,
        0xe49b_69c1_9ef1_4ad2, 0xefbe_4786_384f_25e3, 0x0fc1_9dc6_8b8c_d5b5, 0x240c_a1cc_77ac_9c65,
        0x2de9_2c6f_592b_0275, 0x4a74_84aa_6ea6_e483, 0x5cb0_a9dc_bd41_fbd4, 0x76f9_88da_8311_53b5,
        0x983e_5152_ee66_dfab, 0xa831_c66d_2db4_3210, 0xb003_27c8_98fb_213f, 0xbf59_7fc7_beef_0ee4,
        0xc6e0_0bf3_3da8_8fc2, 0xd5a7_9147_930a_a725, 0x06ca_6351_e003_826f, 0x1429_2967_0a0e_6e70,
        0x27b7_0a85_46d2_2ffc, 0x2e1b_2138_5c26_c926, 0x4d2c_6dfc_5ac4_2aed, 0x5338_0d13_9d95_b3df,
        0x650a_7354_8baf_63de, 0x766a_0abb_3c77_b2a8, 0x81c2_c92e_47ed_aee6, 0x9272_2c85_1482_353b,
        0xa2bf_e8a1_4cf1_0364, 0xa81a_664b_bc42_3001, 0xc24b_8b70_d0f8_9791, 0xc76c_51a3_0654_be30,
        0xd192_e819_d6ef_5218, 0xd699_0624_5565_a910, 0xf40e_3585_5771_202a, 0x106a_a070_32bb_d1b8,
        0x19a4_c116_b8d2_d0c8, 0x1e37_6c08_5141_ab53, 0x2748_774c_df8e_eb99, 0x34b0_bcb5_e19b_48a8,
        0x391c_0cb3_c5c9_5a63, 0x4ed8_aa4a_e341_8acb, 0x5b9c_ca4f_7763_e373, 0x682e_6ff3_d6b2_b8a3,
        0x748f_82ee_5def_b2fc, 0x78a5_636f_4317_2f60, 0x84c8_7814_a1f0_ab72, 0x8cc7_0208_1a64_39ec,
        0x90be_fffa_2363_1e28, 0xa450_6ceb_de82_bde9, 0xbef9_a3f7_b2c6_7915, 0xc671_78f2_e372_532b,
        0xca27_3ece_ea26_619c, 0xd186_b8c7_21c0_c207, 0xeada_7dd6_cde0_eb1e, 0xf57d_4f7f_ee6e_d178,
        0x06f0_67aa_7217_6fba, 0x0a63_7dc5_a2c8_98a6, 0x113f_9804_bef9_0dae, 0x1b71_0b35_131c_471b,
        0x28db_77f5_2304_7d84, 0x32ca_ab7b_40c7_2493, 0x3c9e_be0a_15c9_bebc, 0x431d_67c4_9c10_0d4c,
        0x4cc5_d4be_cb3e_42b6, 0x597f_299c_fc65_7e2a, 0x5fcb_6fab_3ad6_faec, 0x6c44_198c_4a47_5817,
    ];
    let mut h: [u64; 8] = [
        0x6a09_e667_f3bc_c908,
        0xbb67_ae85_84ca_a73b,
        0x3c6e_f372_fe94_f82b,
        0xa54f_f53a_5f1d_36f1,
        0x510e_527f_ade6_82d1,
        0x9b05_688c_2b3e_6c1f,
        0x1f83_d9ab_fb41_bd6b,
        0x5be0_cd19_137e_2179,
    ];

    let bit_len = (data.len() as u128) * 8;
    let mut padded = Vec::with_capacity(data.len() + 128);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 128 != 112 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.chunks_exact(128) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 64];
    for i in 0..8 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

// --- 256-bit unsigned integer arithmetic (little-endian 64-bit limbs) ---

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct U256([u64; 4]);

impl U256 {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0]);

    const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    fn from_le_bytes(b: [u8; 32]) -> Self {
        Self([
            u64::from_le_bytes(b[0..8].try_into().unwrap()),
            u64::from_le_bytes(b[8..16].try_into().unwrap()),
            u64::from_le_bytes(b[16..24].try_into().unwrap()),
            u64::from_le_bytes(b[24..32].try_into().unwrap()),
        ])
    }

    fn from_be_bytes(b: [u8; 32]) -> Self {
        Self([
            u64::from_be_bytes(b[24..32].try_into().unwrap()),
            u64::from_be_bytes(b[16..24].try_into().unwrap()),
            u64::from_be_bytes(b[8..16].try_into().unwrap()),
            u64::from_be_bytes(b[0..8].try_into().unwrap()),
        ])
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[3].to_be_bytes());
        out[8..16].copy_from_slice(&self.0[2].to_be_bytes());
        out[16..24].copy_from_slice(&self.0[1].to_be_bytes());
        out[24..32].copy_from_slice(&self.0[0].to_be_bytes());
        out
    }

    const fn is_zero(self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    const fn is_odd(self) -> bool {
        (self.0[0] & 1) == 1
    }

    const fn bit(self, idx: usize) -> bool {
        ((self.0[idx / 64] >> (idx % 64)) & 1) == 1
    }

    fn cmp_val(self, other: Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }

    fn adc(self, other: Self) -> (Self, u64) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let sum = (self.0[i] as u128) + (other.0[i] as u128) + carry;
            *slot = sum as u64;
            carry = sum >> 64;
        }
        (Self(out), carry as u64)
    }

    fn sbb(self, other: Self) -> (Self, u64) {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let a = self.0[i] as u128;
            let b = (other.0[i] as u128) + borrow;
            if a >= b {
                *slot = (a - b) as u64;
                borrow = 0;
            } else {
                *slot = ((1u128 << 64) + a - b) as u64;
                borrow = 1;
            }
        }
        (Self(out), borrow as u64)
    }

    fn mul_wide(self, other: Self) -> [u64; 8] {
        let mut res = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let prod = (self.0[i] as u128) * (other.0[j] as u128)
                    + (res[i + j] as u128)
                    + carry;
                res[i + j] = prod as u64;
                carry = prod >> 64;
            }
            res[i + 4] = carry as u64;
        }
        res
    }

    fn add_mod(self, other: Self, modulus: Self) -> Self {
        let (sum, carry) = self.adc(other);
        if carry != 0 || sum.cmp_val(modulus) != std::cmp::Ordering::Less {
            sum.sbb(modulus).0
        } else {
            sum
        }
    }

    fn sub_mod(self, other: Self, modulus: Self) -> Self {
        let (diff, borrow) = self.sbb(other);
        if borrow != 0 {
            diff.adc(modulus).0
        } else {
            diff
        }
    }

    fn neg_mod(self, modulus: Self) -> Self {
        if self.is_zero() {
            Self::ZERO
        } else {
            modulus.sbb(self).0
        }
    }

    /// Exact reduction of a 512-bit little-endian integer modulo any non-zero 256-bit `modulus`.
    fn reduce_wide(wide: [u64; 8], modulus: Self) -> Self {
        let mut rem = Self::ZERO;
        for bit_idx in (0..512).rev() {
            let bit = (wide[bit_idx / 64] >> (bit_idx % 64)) & 1;
            let top = rem.0[3] >> 63;
            rem = Self([
                (rem.0[0] << 1) | bit,
                (rem.0[1] << 1) | (rem.0[0] >> 63),
                (rem.0[2] << 1) | (rem.0[1] >> 63),
                (rem.0[3] << 1) | (rem.0[2] >> 63),
            ]);
            if top != 0 || rem.cmp_val(modulus) != std::cmp::Ordering::Less {
                rem = rem.sbb(modulus).0;
            }
        }
        rem
    }

    fn mul_mod_generic(self, other: Self, modulus: Self) -> Self {
        Self::reduce_wide(self.mul_wide(other), modulus)
    }

    fn pow_mod_generic(mut base: Self, exp: Self, modulus: Self) -> Self {
        let mut acc = Self::ONE;
        for i in 0..256 {
            if exp.bit(i) {
                acc = acc.mul_mod_generic(base, modulus);
            }
            base = base.mul_mod_generic(base, modulus);
        }
        acc
    }
}

// --- Curve25519 / Ed25519 (`0x1690c60`, `0x168d120`, `0x169bd50`, `0x169bb20`) ---

/// `p = 2^255 - 19`.
const ED_P: U256 = U256([
    0xffff_ffff_ffff_ffed,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
]);
/// `L = 2^252 + 27742317777372353535851937790883648493`.
const ED_L: U256 = U256([
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
]);
/// `d = -121665 / 121666 mod p`.
const ED_D: U256 = U256([
    0x75eb_4dca_1359_78a3,
    0x0070_0a4d_4141_d8ab,
    0x8cc7_4079_7779_e898,
    0x5203_6cee_2b6f_fe73,
]);
/// `sqrt(-1) = 2^((p - 1) / 4) mod p`.
const ED_SQRT_M1: U256 = U256([
    0xc4ee_1b27_4a0e_a0b0,
    0x2f43_1806_ad2f_e478,
    0x2b4d_0099_3dfb_d7a7,
    0x2b83_2480_4fc1_df0b,
]);
/// `(p + 3) / 8 = 2^252 - 2`.
const ED_P_PLUS_3_DIV_8: U256 = U256([
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x0fff_ffff_ffff_ffff,
]);
/// `p - 2 = 2^255 - 21`.
const ED_P_MINUS_2: U256 = U256([
    0xffff_ffff_ffff_ffeb,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
]);
/// Ed25519 basepoint `B` affine coordinates `(Bx, By)`.
const ED_BX: U256 = U256([
    0xc956_2d60_8f25_d51a,
    0x692c_c760_9525_a7b2,
    0xc0a4_e231_fdd6_dc5c,
    0x2169_36d3_cd6e_53fe,
]);
const ED_BY: U256 = U256([
    0x6666_6666_6666_6658,
    0x6666_6666_6666_6666,
    0x6666_6666_6666_6666,
    0x6666_6666_6666_6666,
]);

/// Fast reduction modulo `2^255 - 19` using `2^256 == 38 (mod ED_P)`.
fn ed_mul(a: U256, b: U256) -> U256 {
    let w = a.mul_wide(b);
    let mut acc = [0u128; 5];
    for i in 0..4 {
        let sum = (w[i] as u128) + (w[i + 4] as u128) * 38 + acc[i];
        acc[i] = sum & 0xffff_ffff_ffff_ffff;
        acc[i + 1] += sum >> 64;
    }
    let fold = acc[4] * 38;
    let s0 = acc[0] + (fold & 0xffff_ffff_ffff_ffff);
    let s1 = acc[1] + (fold >> 64) + (s0 >> 64);
    let s2 = acc[2] + (s1 >> 64);
    let s3 = acc[3] + (s2 >> 64);
    let hi_bits = (s3 >> 63) * 19;
    let r0 = (s0 & 0xffff_ffff_ffff_ffff) + hi_bits;
    let r1 = (s1 & 0xffff_ffff_ffff_ffff) + (r0 >> 64);
    let r2 = (s2 & 0xffff_ffff_ffff_ffff) + (r1 >> 64);
    let r3 = (s3 & 0x7fff_ffff_ffff_ffff) + (r2 >> 64);
    let mut res = U256([r0 as u64, r1 as u64, r2 as u64, r3 as u64]);
    while res.cmp_val(ED_P) != std::cmp::Ordering::Less {
        res = res.sbb(ED_P).0;
    }
    res
}

fn ed_pow(mut base: U256, exp: U256) -> U256 {
    let mut acc = U256::ONE;
    for i in 0..256 {
        if exp.bit(i) {
            acc = ed_mul(acc, base);
        }
        base = ed_mul(base, base);
    }
    acc
}

#[derive(Clone, Copy)]
struct EdPoint {
    x: U256,
    y: U256,
    z: U256,
    t: U256,
}

impl EdPoint {
    const IDENTITY: Self = Self {
        x: U256::ZERO,
        y: U256::ONE,
        z: U256::ONE,
        t: U256::ZERO,
    };

    fn basepoint() -> Self {
        Self {
            x: ED_BX,
            y: ED_BY,
            z: U256::ONE,
            t: ed_mul(ED_BX, ED_BY),
        }
    }

    fn negate(self) -> Self {
        Self {
            x: self.x.neg_mod(ED_P),
            y: self.y,
            z: self.z,
            t: self.t.neg_mod(ED_P),
        }
    }

    fn add(self, other: Self) -> Self {
        let a = ed_mul(self.y.sub_mod(self.x, ED_P), other.y.sub_mod(other.x, ED_P));
        let b = ed_mul(self.y.add_mod(self.x, ED_P), other.y.add_mod(other.x, ED_P));
        let two_d = ED_D.add_mod(ED_D, ED_P);
        let c = ed_mul(ed_mul(two_d, self.t), other.t);
        let z1z2 = ed_mul(self.z, other.z);
        let d = z1z2.add_mod(z1z2, ED_P);
        let e = b.sub_mod(a, ED_P);
        let f = d.sub_mod(c, ED_P);
        let g = d.add_mod(c, ED_P);
        let h = b.add_mod(a, ED_P);
        Self {
            x: ed_mul(e, f),
            y: ed_mul(g, h),
            z: ed_mul(f, g),
            t: ed_mul(e, h),
        }
    }

    fn scalar_mul(mut self, scalar: U256) -> Self {
        let mut acc = Self::IDENTITY;
        for i in 0..256 {
            if scalar.bit(i) {
                acc = acc.add(self);
            }
            self = self.add(self);
        }
        acc
    }

    fn mul_by_cofactor(self) -> Self {
        let p2 = self.add(self);
        let p4 = p2.add(p2);
        p4.add(p4)
    }

    fn is_identity(self) -> bool {
        self.x.is_zero() && self.y == self.z
    }
}

fn ed25519_decompress_point(bytes: &[u8; 32]) -> Option<EdPoint> {
    let sign = (bytes[31] >> 7) & 1;
    let mut y_bytes = *bytes;
    y_bytes[31] &= 0x7f;
    // Matches `0x1690c60` 51-bit limb unpacking: reduces `y mod p` without rejecting `y >= p`.
    let mut y = U256::from_le_bytes(y_bytes);
    if y.cmp_val(ED_P) != std::cmp::Ordering::Less {
        y = y.sbb(ED_P).0;
    }
    let y2 = ed_mul(y, y);
    let u = y2.sub_mod(U256::ONE, ED_P);
    let v = ed_mul(ED_D, y2).add_mod(U256::ONE, ED_P);
    let v_inv = ed_pow(v, ED_P_MINUS_2);
    let xx = ed_mul(u, v_inv);
    let mut x = ed_pow(xx, ED_P_PLUS_3_DIV_8);
    if ed_mul(x, x) != xx {
        x = ed_mul(x, ED_SQRT_M1);
        if ed_mul(x, x) != xx {
            return None;
        }
    }
    // `sqrt_ratio_i` chooses the non-negative (`even`) root, then `0x1690db7..0x1690e62`
    // negates `x` when the high bit is 1 (accepting `(-0, y) = (0, y)`).
    if x.is_odd() {
        x = x.neg_mod(ED_P);
    }
    if sign == 1 {
        x = x.neg_mod(ED_P);
    }
    Some(EdPoint {
        x,
        y,
        z: U256::ONE,
        t: ed_mul(x, y),
    })
}

/// Checks Curve25519 compressed Edwards Y decompression matching `0x1690c60`.
pub fn ed25519_decompress_pubkey(pubkey: &[u8; 32]) -> bool {
    ed25519_decompress_point(pubkey).is_some()
}

/// Exact cofactored Ed25519 verification matching `0x169bd50` -> `0x169bb20`:
/// - `s` must be canonical (`sig[63] & 0x80 == 0` and `s < L`, `0x168d450`);
/// - `A` and `R` must decompress (`0x1690c60`);
/// - `8 * (R - (s * B - k * A)) == O` (`0x1690a00` + `0x169bc43..0x169bd2e`).
pub fn ed25519_verify_cofactored(pubkey: &[u8; 32], signature: &[u8; 64], msg: &[u8]) -> bool {
    if signature[63] & 0x80 != 0 {
        return false;
    }
    let s = U256::from_le_bytes(signature[32..64].try_into().unwrap());
    if s.cmp_val(ED_L) != std::cmp::Ordering::Less {
        return false;
    }
    let Some(a_point) = ed25519_decompress_point(pubkey) else {
        return false;
    };
    let r_bytes: [u8; 32] = signature[0..32].try_into().unwrap();
    let Some(r_point) = ed25519_decompress_point(&r_bytes) else {
        return false;
    };

    let mut hash_input = Vec::with_capacity(64 + msg.len());
    hash_input.extend_from_slice(&r_bytes);
    hash_input.extend_from_slice(pubkey);
    hash_input.extend_from_slice(msg);
    let digest = sha512(&hash_input);
    let mut digest_limbs = [0u64; 8];
    for i in 0..8 {
        digest_limbs[i] = u64::from_le_bytes(digest[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    let k = U256::reduce_wide(digest_limbs, ED_L);

    let neg_a = a_point.negate();
    let r_calc = EdPoint::basepoint().scalar_mul(s).add(neg_a.scalar_mul(k));
    let diff = r_point.add(r_calc.negate());
    diff.mul_by_cofactor().is_identity()
}

// --- secp256k1 ECDSA public-key recovery (`0x1536a90`) ---

/// `P = 2^256 - 2^32 - 977`.
const SECP_P: U256 = U256([
    0xffff_fffe_ffff_fc2f,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
]);
/// `(P + 1) / 4`.
const SECP_SQRT_EXP: U256 = U256([
    0xffff_ffff_bfff_ff0c,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x3fff_ffff_ffff_ffff,
]);
/// `P - 2`.
const SECP_P_MINUS_2: U256 = U256([
    0xffff_fffe_ffff_fc2d,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
]);
/// Curve order `N`.
const SECP_N: U256 = U256([
    0xbfd2_5e8c_d036_4141,
    0xbaae_dce6_af48_a03b,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
]);
/// `N - 2`.
const SECP_N_MINUS_2: U256 = U256([
    0xbfd2_5e8c_d036_413f,
    0xbaae_dce6_af48_a03b,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
]);
const SECP_GX: U256 = U256([
    0x59f2_815b_16f8_1798,
    0x029b_fcdb_2dce_28d9,
    0x55a0_6295_ce87_0b07,
    0x79be_667e_f9dc_bbac,
]);
const SECP_GY: U256 = U256([
    0x9c47_d08f_fb10_d4b8,
    0xfd17_b448_a685_5419,
    0x5da4_fbfc_0e11_08a8,
    0x483a_da77_26a3_c465,
]);

/// Fast reduction modulo `SECP_P` using `2^256 == 0x1_0000_03d1 (mod SECP_P)`.
fn secp_mul(a: U256, b: U256) -> U256 {
    const K: u128 = 0x1_0000_03d1;
    let w = a.mul_wide(b);
    let mut acc = [0u128; 5];
    for i in 0..4 {
        let sum = (w[i] as u128) + (w[i + 4] as u128) * K + acc[i];
        acc[i] = sum & 0xffff_ffff_ffff_ffff;
        acc[i + 1] += sum >> 64;
    }
    let fold = acc[4] * K;
    let s0 = acc[0] + (fold & 0xffff_ffff_ffff_ffff);
    let s1 = acc[1] + (fold >> 64) + (s0 >> 64);
    let s2 = acc[2] + (s1 >> 64);
    let s3 = acc[3] + (s2 >> 64);
    let top = s3 >> 64;
    let mut res = U256([s0 as u64, s1 as u64, s2 as u64, s3 as u64]);
    if top != 0 {
        let add_k = U256([(top * K) as u64, ((top * K) >> 64) as u64, 0, 0]);
        let (sum, carry) = res.adc(add_k);
        res = sum;
        if carry != 0 {
            res = res.sbb(SECP_P).0;
        }
    }
    while res.cmp_val(SECP_P) != std::cmp::Ordering::Less {
        res = res.sbb(SECP_P).0;
    }
    res
}

fn secp_pow(mut base: U256, exp: U256) -> U256 {
    let mut acc = U256::ONE;
    for i in 0..256 {
        if exp.bit(i) {
            acc = secp_mul(acc, base);
        }
        base = secp_mul(base, base);
    }
    acc
}

/// Jacobian projective point `(X, Y, Z)` on `y^2 = x^3 + 7 (mod SECP_P)`.
#[derive(Clone, Copy)]
struct SecpJac {
    x: U256,
    y: U256,
    z: U256,
}

impl SecpJac {
    const INFINITY: Self = Self {
        x: U256::ZERO,
        y: U256::ONE,
        z: U256::ZERO,
    };

    const fn from_affine(x: U256, y: U256) -> Self {
        Self { x, y, z: U256::ONE }
    }

    fn double(self) -> Self {
        if self.z.is_zero() || self.y.is_zero() {
            return Self::INFINITY;
        }
        let y2 = secp_mul(self.y, self.y);
        let s = secp_mul(U256::from_u64(4), secp_mul(self.x, y2));
        let m = secp_mul(U256::from_u64(3), secp_mul(self.x, self.x));
        let x3 = secp_mul(m, m).sub_mod(s.add_mod(s, SECP_P), SECP_P);
        let y4 = secp_mul(y2, y2);
        let y3 = secp_mul(m, s.sub_mod(x3, SECP_P))
            .sub_mod(secp_mul(U256::from_u64(8), y4), SECP_P);
        let z3 = secp_mul(self.y.add_mod(self.y, SECP_P), self.z);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn add(self, other: Self) -> Self {
        if self.z.is_zero() {
            return other;
        }
        if other.z.is_zero() {
            return self;
        }
        let z1z1 = secp_mul(self.z, self.z);
        let z2z2 = secp_mul(other.z, other.z);
        let u1 = secp_mul(self.x, z2z2);
        let u2 = secp_mul(other.x, z1z1);
        let s1 = secp_mul(self.y, secp_mul(other.z, z2z2));
        let s2 = secp_mul(other.y, secp_mul(self.z, z1z1));
        if u1 == u2 {
            return if s1 == s2 {
                self.double()
            } else {
                Self::INFINITY
            };
        }
        let h = u2.sub_mod(u1, SECP_P);
        let r = s2.sub_mod(s1, SECP_P);
        let h2 = secp_mul(h, h);
        let h3 = secp_mul(h, h2);
        let u1h2 = secp_mul(u1, h2);
        let x3 = secp_mul(r, r)
            .sub_mod(h3, SECP_P)
            .sub_mod(u1h2.add_mod(u1h2, SECP_P), SECP_P);
        let y3 = secp_mul(r, u1h2.sub_mod(x3, SECP_P)).sub_mod(secp_mul(s1, h3), SECP_P);
        let z3 = secp_mul(h, secp_mul(self.z, other.z));
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn scalar_mul(mut self, scalar: U256) -> Self {
        let mut acc = Self::INFINITY;
        for i in 0..256 {
            if scalar.bit(i) {
                acc = acc.add(self);
            }
            self = self.double();
        }
        acc
    }

    fn to_affine(self) -> Option<(U256, U256)> {
        if self.z.is_zero() {
            return None;
        }
        let z_inv = secp_pow(self.z, SECP_P_MINUS_2);
        let z_inv2 = secp_mul(z_inv, z_inv);
        let z_inv3 = secp_mul(z_inv2, z_inv);
        Some((secp_mul(self.x, z_inv2), secp_mul(self.y, z_inv3)))
    }
}

/// Recovers the 20-byte Ethereum address from `sig` and `digest` matching `0x1536a90`.
pub fn ecrecover_eth_address(sig: &EthSignature, digest: &[u8; 32]) -> Option<Address> {
    let rec_id = normalize_recovery_id(sig.v)?;
    let r = U256::from_be_bytes(sig.r);
    let s = U256::from_be_bytes(sig.s);
    if r.is_zero()
        || s.is_zero()
        || r.cmp_val(SECP_N) != std::cmp::Ordering::Less
        || s.cmp_val(SECP_N) != std::cmp::Ordering::Less
    {
        return None;
    }
    // `rec_id` is always 0 or 1 here, so `x = r < SECP_N < SECP_P`.
    let x = r;
    let y2 = secp_mul(secp_mul(x, x), x).add_mod(U256::from_u64(7), SECP_P);
    let mut y = secp_pow(y2, SECP_SQRT_EXP);
    if secp_mul(y, y) != y2 {
        return None;
    }
    if (y.is_odd() as u8) != rec_id {
        y = y.neg_mod(SECP_P);
    }

    let r_pt = SecpJac::from_affine(x, y);
    let g_pt = SecpJac::from_affine(SECP_GX, SECP_GY);
    let mut z = U256::from_be_bytes(*digest);
    if z.cmp_val(SECP_N) != std::cmp::Ordering::Less {
        z = z.sbb(SECP_N).0;
    }
    let r_inv = U256::pow_mod_generic(r, SECP_N_MINUS_2, SECP_N);
    let u1 = z.mul_mod_generic(r_inv, SECP_N).neg_mod(SECP_N);
    let u2 = s.mul_mod_generic(r_inv, SECP_N);
    let (qx, qy) = g_pt.scalar_mul(u1).add(r_pt.scalar_mul(u2)).to_affine()?;

    let mut uncompressed = [0u8; 64];
    uncompressed[0..32].copy_from_slice(&qx.to_be_bytes());
    uncompressed[32..64].copy_from_slice(&qy.to_be_bytes());
    let hash = keccak256(&uncompressed);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    Some(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keccak256_and_sha512_match_known_test_vectors() {
        assert_eq!(
            keccak256(b""),
            [
                0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc,
                0xc7, 0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa,
                0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
            ]
        );
        let h = sha512(b"abc");
        assert_eq!(
            &h[..8],
            &[0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba]
        );
        assert_eq!(
            &h[56..],
            &[0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f]
        );
    }

    #[test]
    fn recovery_id_matches_0x1536a90_low_byte_table() {
        assert_eq!(normalize_recovery_id(0), Some(0));
        assert_eq!(normalize_recovery_id(1), Some(1));
        assert_eq!(normalize_recovery_id(27), Some(0));
        assert_eq!(normalize_recovery_id(28), Some(1));
        assert_eq!(normalize_recovery_id(35), Some(0));
        assert_eq!(normalize_recovery_id(36), Some(1));
        assert_eq!(normalize_recovery_id(0x11b), Some(0)); // low byte 27
        assert_eq!(normalize_recovery_id(2), None);
        assert_eq!(normalize_recovery_id(26), None);
        assert_eq!(normalize_recovery_id(29), None);
        assert_eq!(normalize_recovery_id(34), None);
        assert_eq!(normalize_recovery_id(0x102), None); // low byte 2
    }

    #[test]
    fn l1_map_form_transitions_match_32_and_64_boundaries() {
        let mut form = L1MapForm::Ring;
        form.apply_entry_transition(63, false);
        assert_eq!(form, L1MapForm::Ring);
        form.apply_entry_transition(64, true); // hit at 64 never promotes
        assert_eq!(form, L1MapForm::Ring);
        form.apply_entry_transition(64, false); // miss at 64 promotes
        assert_eq!(form, L1MapForm::Tree);
        form.apply_entry_transition(32, false); // >= 32 stays Tree
        assert_eq!(form, L1MapForm::Tree);
        form.apply_entry_transition(31, true); // < 32 demotes even on hit
        assert_eq!(form, L1MapForm::Ring);
    }
}
