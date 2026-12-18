// SPDX-License-Identifier: MIT
// Two separate conversion sites. This is only a formatter selection probe.
#[no_mangle]
pub fn convert(margin: u64) -> i64 {
    i64::try_from(margin).unwrap()
}

mod qty {
    #[no_mangle]
    pub fn qty(size: u64) -> i64 {
        i64::try_from(size).unwrap()
    }
}
