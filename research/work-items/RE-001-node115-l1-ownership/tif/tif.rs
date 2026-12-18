#[derive(Debug)]
pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }
#[no_mangle]
pub fn tif(x: &&Tif, f: &mut std::fmt::Formatter) -> std::fmt::Result {
    std::fmt::Debug::fmt(x,f)
}
#[no_mangle]
pub fn value(x: &Tif, f: &mut std::fmt::Formatter) -> std::fmt::Result {
    std::fmt::Debug::fmt(x,f)
}
