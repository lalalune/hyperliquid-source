#![forbid(unsafe_code)]

//! Clean-room node #115 `vaults` action and `SubAccount` `serde::Serialize` rebuild.
//!
//! Target: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

use serde::{Serialize, Serializer};
use std::collections::BTreeSet;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct User(pub [u8; 20]);

impl Serialize for User {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 2 + 2 * 20];
        impl_serde::serialize::serialize_raw(&mut slice, &self.0, serializer)
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Nonce(pub u64);

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultDistributeAction {
    pub vault_address: User,
    pub usd: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultTransferAction {
    pub vault_address: User,
    pub is_deposit: bool,
    pub usd: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultModifyAction {
    pub vault_address: User,
    pub allow_deposits: Option<bool>,
    pub always_close_on_withdraw: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateVaultAction {
    pub name: String,
    pub description: String,
    pub initial_usd: u64,
    pub nonce: Nonce,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_usdc_fee: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSubAccountAction {
    pub name: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubAccountModifyAction {
    pub sub_account_user: User,
    pub name: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubAccountTransferAction {
    pub sub_account_user: User,
    pub is_deposit: bool,
    pub usd: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubAccountSpotTransferAction {
    pub sub_account_user: User,
    pub is_deposit: bool,
    pub token: String,
    pub amount: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct SubAccount {
    #[serde(rename = "n")]
    pub name: String,
    #[serde(rename = "s")]
    pub sub_account_user: User,
    #[serde(rename = "m")]
    pub master: User,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParentVaultState {
    pub child_addresses: BTreeSet<User>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParentVaultStateVec {
    pub child_addresses: Vec<User>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SharedFieldPin {
    pub a: Option<u64>,
    pub b: Option<u64>,
    pub c: Nonce,
    pub d: Nonce,
    pub e: Option<bool>,
    pub f: Option<bool>,
    pub g: String,
    pub h: String,
    pub i: User,
    pub j: User,
    pub k: u64,
    pub l: bool,
}

macro_rules! def_action_enum {
    ($name:ident) => {
        #[derive(Clone, Debug, Serialize)]
        #[serde(tag = "type", rename_all = "camelCase")]
        pub enum $name {
            VaultDistribute(VaultDistributeAction),
            VaultTransfer(VaultTransferAction),
            VaultModify(VaultModifyAction),
            CreateVault(CreateVaultAction),
            CreateSubAccount(CreateSubAccountAction),
            SubAccountModify(SubAccountModifyAction),
            SubAccountTransfer(SubAccountTransferAction),
            SubAccountSpotTransfer(SubAccountSpotTransferAction),
            Pin1(SharedFieldPin),
            Pin2(SharedFieldPin),
            Pin3(SharedFieldPin),
            Pin4(SharedFieldPin),
        }
    };
}

def_action_enum!(ActionA);
def_action_enum!(ActionB);

#[inline(never)]
pub fn ser_json<T: Serialize>(v: &T) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

#[inline(never)]
pub fn ser_json_pretty<T: Serialize>(v: &T) -> Vec<u8> {
    serde_json::to_vec_pretty(v).unwrap()
}

#[inline(never)]
pub fn ser_rmp_named<T: Serialize>(v: &T) -> Vec<u8> {
    rmp_serde::to_vec_named(v).unwrap()
}

#[inline(never)]
pub fn ser_rmp_compact<T: Serialize>(v: &T) -> Vec<u8> {
    rmp_serde::to_vec(v).unwrap()
}

macro_rules! pin_raw {
    ($fn_name:ident, $len:expr) => {
        #[inline(never)]
        pub fn $fn_name(bytes: &[u8; $len]) -> Vec<u8> {
            let mut buf = Vec::new();
            let mut se = serde_json::Serializer::pretty(&mut buf);
            let mut slice = [0u8; 2 + 2 * $len];
            impl_serde::serialize::serialize_raw(&mut slice, bytes, &mut se).unwrap();
            buf
        }
    };
}
pin_raw!(pin_raw_1, 20);
pin_raw!(pin_raw_2, 32);
pin_raw!(pin_raw_3, 16);
pin_raw!(pin_raw_4, 48);
pin_raw!(pin_raw_5, 64);

fn main() {
    let mut n = 0usize;
    let pin = SharedFieldPin {
        a: Some(1),
        b: None,
        c: Nonce(1),
        d: Nonce(2),
        e: Some(true),
        f: None,
        g: String::new(),
        h: String::new(),
        i: User::default(),
        j: User::default(),
        k: 1,
        l: false,
    };
    let a1 = std::hint::black_box(ActionA::Pin1(pin.clone()));
    let a2 = std::hint::black_box(ActionB::Pin1(pin));
    n += ser_json(&a1).len()
        + ser_json_pretty(&a1).len()
        + ser_rmp_named(&a1).len()
        + ser_rmp_compact(&a1).len();
    n += ser_json(&a2).len()
        + ser_json_pretty(&a2).len()
        + ser_rmp_named(&a2).len()
        + ser_rmp_compact(&a2).len();

    let sa_v = std::hint::black_box(vec![SubAccount {
        name: String::new(),
        sub_account_user: User::default(),
        master: User::default(),
    }]);
    let sa_o = std::hint::black_box(Some(SubAccount {
        name: String::new(),
        sub_account_user: User::default(),
        master: User::default(),
    }));
    n += ser_json(&sa_v).len()
        + ser_json_pretty(&sa_v).len()
        + ser_rmp_named(&sa_v).len()
        + ser_rmp_compact(&sa_v).len();
    n += ser_json(&sa_o).len()
        + ser_json_pretty(&sa_o).len()
        + ser_rmp_named(&sa_o).len()
        + ser_rmp_compact(&sa_o).len();

    let pvs1 = std::hint::black_box(vec![ParentVaultState {
        child_addresses: BTreeSet::new(),
    }]);
    let pvs2 = std::hint::black_box(Some(ParentVaultState {
        child_addresses: BTreeSet::new(),
    }));
    let pvsv1 = std::hint::black_box(vec![ParentVaultStateVec {
        child_addresses: Vec::new(),
    }]);
    let pvsv2 = std::hint::black_box(Some(ParentVaultStateVec {
        child_addresses: Vec::new(),
    }));
    n += ser_json(&pvs1).len() + ser_json_pretty(&pvs1).len() + ser_rmp_named(&pvs1).len();
    n += ser_json(&pvs2).len() + ser_json_pretty(&pvs2).len() + ser_rmp_named(&pvs2).len();
    n += ser_json(&pvsv1).len() + ser_json_pretty(&pvsv1).len() + ser_rmp_named(&pvsv1).len();
    n += ser_json(&pvsv2).len() + ser_json_pretty(&pvsv2).len() + ser_rmp_named(&pvsv2).len();

    n += pin_raw_1(std::hint::black_box(&[0u8; 20])).len()
        + pin_raw_2(std::hint::black_box(&[0u8; 32])).len()
        + pin_raw_3(std::hint::black_box(&[0u8; 16])).len()
        + pin_raw_4(std::hint::black_box(&[0u8; 48])).len()
        + pin_raw_5(std::hint::black_box(&[0u8; 64])).len();

    println!("{n}");
}
