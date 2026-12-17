pub mod eip1559 {
    pub mod constants {
        pub const GAS_LIMIT_BOUND_DIVISOR: u64 = 1024;
    }
    pub struct BaseFeeParams {
        pub max_change_denominator: u128,
        pub elasticity_multiplier: u128,
    }
    pub mod helpers {
        include!(concat!(env!("EIPS"), "/src/eip1559/helpers.rs"));
    }
}
