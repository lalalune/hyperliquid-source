// How long an order rests.
#[derive(Ser, Clone, Copy, PartialEq)] pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }
