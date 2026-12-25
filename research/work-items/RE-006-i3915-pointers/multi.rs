#![crate_type = "rlib"]
pub mod book {
    #[inline(never)]
    pub fn empty() -> std::collections::HashMap<u64, u64> {
        std::collections::HashMap::new()
    }
}
pub mod user {
    #[inline(never)]
    pub fn empty() -> std::collections::HashMap<u32, u16> {
        std::collections::HashMap::new()
    }
}
