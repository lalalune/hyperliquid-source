pub mod book {
    #[derive(Debug)]
    pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }
    #[no_mangle]
    pub fn as_tif<'a>(x: &'a &'a Tif) -> &'a dyn std::fmt::Debug { x }
    #[no_mangle]
    pub fn value(x: &Tif) -> &dyn std::fmt::Debug { x }
}
#[no_mangle]
pub fn as_debug(x: &Option<book::Tif>) -> &dyn std::fmt::Debug { x }
