//! Adapters for the native dispatcher. Only the fields used here are modeled.
use crate::delay::{DelayConfig as Settings, DelayError, ModifyWire, OrderWire, Timing};

#[repr(align(16))]
pub struct OpaquePayload([u64; 12]);

#[repr(u16)]
pub enum ActionError {
    Opaque(OpaquePayload) = 0,
    InvalidPriority = 0xb6,
    InvalidOrderType = 0xb7,
    InvalidAsset = 0xb9,
    MixedOrderTypes = 0xba,
    InvalidLength(*const BatchModify) = 0x158,
    Last = 417,
}

#[repr(C)]
pub struct DelayConfig {
    pub cap: u64,
    pub unknown: [u64; 3],
    pub minimum: f64,
    pub default_delay: f64,
    pub maximum: f64,
}

impl DelayConfig {
    fn settings(&self) -> Settings {
        Settings {
            cap_priority: self.cap != 0,
            minimum_delay: self.minimum,
            default_delay: self.default_delay,
            maximum_priority: self.maximum,
        }
    }
}

#[repr(C)]
pub struct BatchModify {
    rows: Vec<ModifyWire>,
    flag: bool,
}

#[repr(C)]
pub struct SingleModifyAction {
    row: ModifyWire,
    flag: bool,
}

#[repr(C)]
pub struct Orders {
    rows: Vec<OrderWire>,
    unknown: [u64; 7],
    grouping: u8,
    priority: u32,
}

#[repr(C)]
pub struct CancelAction {
    pub rows: [usize; 3],
    pub flag: bool,
}

pub struct Flag55Action([u8; 78]);

#[inline(never)]
pub fn single(m: &SingleModifyAction, cfg: &DelayConfig) -> Result<f64, ActionError> {
    Ok(cfg
        .settings()
        .seconds(
            0x92,
            Timing::Modify {
                row: &m.row,
                use_default: m.flag,
            },
        )
        .unwrap()
        .unwrap())
}
#[inline(never)]
pub fn batch(b: &BatchModify, cfg: &DelayConfig) -> Result<f64, ActionError> {
    cfg.settings()
        .seconds(
            0x88,
            Timing::BatchModify {
                rows: &b.rows,
                use_default: b.flag,
            },
        )
        .unwrap()
        .map_err(|_| ActionError::InvalidLength(b))
}
#[inline(never)]
pub fn order(o: &Orders, cfg: &DelayConfig) -> Result<f64, ActionError> {
    cfg.settings()
        .seconds(
            0x94,
            Timing::Order {
                rows: &o.rows,
                grouping: o.grouping,
                priority: o.priority,
            },
        )
        .unwrap()
        .map_err(|e| match e {
            DelayError::InvalidPriority => ActionError::InvalidPriority,
            DelayError::InvalidOrderType => ActionError::InvalidOrderType,
            DelayError::InvalidAsset => ActionError::InvalidAsset,
            DelayError::MixedOrderTypes => ActionError::MixedOrderTypes,
            DelayError::TooManyModifications => unreachable!(),
        })
}
