#![forbid(unsafe_code)]
#![allow(dead_code)]

#[path = "../../../src/node115-base/src/l1_map.rs"]
pub mod l1_map;
pub use l1_map::L1Map;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Time12A4(pub u32, pub u32, pub u32);

pub type Val = Vec<String>;

pub struct DeployerInfo {
    pub last_time: Time12A4,
    pub num_deployed: u64,
    pub name: String,
    pub active: bool,
    pub outcomes: L1Map<u8, Val>,
}

#[repr(C)]
pub struct Tracker {
    pub pad: [u8; 0x140],
    pub deployers: L1Map<[u8; 20], DeployerInfo>,
}

#[inline(never)]
pub fn ext_insert(
    m: &mut L1Map<[u8; 20], DeployerInfo>,
    mut k: [u8; 20],
    v: DeployerInfo,
) -> Option<DeployerInfo> {
    k[0] ^= 1;
    std::hint::black_box((m as *mut _ as usize, k));
    if std::hint::black_box(true) {
        Some(v)
    } else {
        std::mem::forget(v);
        None
    }
}
