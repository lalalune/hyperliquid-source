//! Resting order and its slab node.

/// 0xf0 B. `children` and `extra` are the heap fields released by the node #115
/// drop glue `0x5957f70` / `0x243a3b0`; `_p*` bytes are not recovered.
#[repr(C)]
pub struct Order {
    pub _p0: [u64; 6],
    pub children: Vec<u64>,
    pub _p1: [u64; 2],
    pub extra: Option<Vec<[u64; 4]>>,
    pub _p2: [u64; 4],
    pub limit_px: i64,
    pub _p3: [u8; 0x1a],
    pub side: hl_re006_ob_ext::Side,
    pub _p4: [u8; 5],
    pub priority: Option<u32>,
    pub sz: u64,
    pub _p5: u64,
    pub oid: u64,
    pub user: [u8; 20],
}
const _: [(); 0xf0] = [(); std::mem::size_of::<Order>()];

/// Slab node: an order with its level links (0x110 B).
#[repr(C)]
pub struct BookOrder {
    pub prev: Option<usize>,
    pub next: Option<usize>,
    pub order: Order,
}
const _: [(); 0x110] = [(); std::mem::size_of::<BookOrder>()];
