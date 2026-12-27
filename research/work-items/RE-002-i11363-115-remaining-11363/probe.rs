#![no_std]

mod diagnostic {
    pub struct Flags {
        pub is_production: bool,
        pub crash_on_crit: bool,
    }

    impl Flags {
        #[no_mangle]
        pub fn check(&self) {
            assert!(!(self.is_production && self.crash_on_crit));
        }
    }
}
