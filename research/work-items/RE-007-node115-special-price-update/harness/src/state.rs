//! The two exchange states. Only the offsets that the compared function uses are meaningful.
use lookup::Clearinghouses;
use oracle::Time;

#[repr(C)]
pub struct State<const A: usize, const B: usize> {
    before_time: [u64; 12],
    pub time: Time,
    before_prices: [u8; 0x7a0 - 0x6c],
    pub usdt_usdc_px: f64,
    pub native_px: f64,
    before_clearinghouses: [u64; A],
    pub clearinghouses: Clearinghouses,
    before_chain: [u8; B],
    pub chain: u8,
}
pub type ShortState = State<2, { 0xb9a - 0x7d8 }>;
pub type LongState = State<{ (0x1330 - 0x7b0) / 8 }, { 0x170a - 0x1348 }>;

const _: [(); 0x60] = [(); std::mem::offset_of!(ShortState, time)];
const _: [(); 0x7a0] = [(); std::mem::offset_of!(ShortState, usdt_usdc_px)];
const _: [(); 0x7c0] = [(); std::mem::offset_of!(ShortState, clearinghouses)];
const _: [(); 0xb9a] = [(); std::mem::offset_of!(ShortState, chain)];
const _: [(); 0x7a0] = [(); std::mem::offset_of!(LongState, usdt_usdc_px)];
const _: [(); 0x1330] = [(); std::mem::offset_of!(LongState, clearinghouses)];
const _: [(); 0x170a] = [(); std::mem::offset_of!(LongState, chain)];
