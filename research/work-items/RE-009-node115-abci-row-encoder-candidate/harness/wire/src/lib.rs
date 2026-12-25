#[derive(Clone, Copy)]
pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }
#[derive(Clone, Copy)]
pub enum Tpsl { Tp, Sl }
#[derive(Clone, Copy)]
pub struct Limit { pub tif: Tif }
#[derive(Clone, Copy)]
pub struct Trigger { pub trigger_px: u64, pub is_market: bool, pub tpsl: Tpsl }
#[derive(Clone, Copy)]
pub enum OrderType {
    Limit(Limit),
    Trigger(Trigger),
}
pub struct Row {
    pub order_type: OrderType,
    pub px: u64,
    pub sz: u64,
    pub asset: u32,
    pub cloid: Option<[u8; 16]>,
    pub is_buy: bool,
    pub reduce_only: bool,
}
impl OrderType {
    pub fn code(&self) -> u8 {
        match *self {
            OrderType::Limit(Limit { tif }) => match tif {
                Tif::Alo => 1,
                Tif::Ioc => 3,
                Tif::Gtc => 2,
                Tif::FrontendMarket => 8,
                Tif::LiquidationMarket => 9,
            },
            OrderType::Trigger(Trigger { is_market, tpsl, .. }) => match (tpsl, is_market) {
                (Tpsl::Tp, true) => 4,
                (Tpsl::Tp, false) => 5,
                (Tpsl::Sl, true) => 6,
                (Tpsl::Sl, false) => 7,
            },
        }
    }
    pub fn trigger_px(&self) -> Option<u64> {
        match *self {
            OrderType::Trigger(t) => Some(t.trigger_px),
            _ => None,
        }
    }
    pub fn wire(&self) -> (u8, u64) {
        let px = match *self { OrderType::Trigger(t) => t.trigger_px, _ => 0 };
        (self.code(), px)
    }
}
