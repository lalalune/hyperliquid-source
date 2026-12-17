// Layout witnesses for the parent formatter. The list element type is provisional.
#[derive(Debug)]
#[repr(transparent)]
pub struct Discount(pub f64);

#[repr(C)]
#[derive(Debug)]
pub struct ValidateCrossSupportAddArgs<'a> {
    pub vip_add_rates: &'a Vec<f64>,
    pub mm_add_rates: &'a Vec<f64>,
    pub cross_rates: &'a Vec<f64>,
    pub add: f64,
    pub cross: f64,
    pub referral_discount: f64,
    pub max_stake_discount: Discount,
    pub max_keep: f64,
    pub referrer_keep: f64,
}

#[no_mangle]
pub fn parent<'a>(value: &'a &'a ValidateCrossSupportAddArgs<'a>) -> &'a dyn std::fmt::Debug {
    value
}

fn main() {}
