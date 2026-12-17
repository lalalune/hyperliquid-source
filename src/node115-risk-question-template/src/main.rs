#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Node #115 0x3c0c7c0: question template name (see README.md). MIT.
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(u16)]
pub enum RiskError {
    Msg(String) = 0,
    Pair(String, String) = 2,
    Missing = 0xfc,
    Static(&'static str) = 0x191,
    Sub(u8) = 0x193,
    S0(String, Vec<u64>, String) = 16,
    S1(String, Vec<u64>, String) = 17,
    S2(String, Vec<u64>, String) = 18,
    S3(String, Vec<u64>, String) = 19,
    S4(String, Vec<u64>, String) = 20,
    S5(String, Vec<u64>, String) = 21,
    S6(String, Vec<u64>, String) = 22,
    S7(String, Vec<u64>, String) = 23,
    S8(String, Vec<u64>, String) = 24,
    S9(String, Vec<u64>, String) = 25,
    S10(String, Vec<u64>, String) = 26,
    S11(String, Vec<u64>, String) = 27,
    S12(String, Vec<u64>, String) = 28,
    S13(String, Vec<u64>, String) = 29,
    S14(String, Vec<u64>, String) = 30,
    S15(String, Vec<u64>, String) = 31,
    S16(String, Vec<u64>, String) = 32,
    S17(String, Vec<u64>, String) = 33,
    S18(String, Vec<u64>, String) = 34,
    S19(String, Vec<u64>, String) = 35,
    S20(String, Vec<u64>, String) = 36,
    S21(String, Vec<u64>, String) = 37,
    S22(String, Vec<u64>, String) = 38,
    S23(String, Vec<u64>, String) = 39,
    B(Box<RiskError>) = 0x100,
    W(String, String, String, String, u64, u64) = 0x101,
    Last = 0x1a1,
}

#[inline(never)]
pub fn template_name(name: &String) -> Result<String, RiskError> {
    let rest = name
        .strip_prefix("template:")
        .ok_or(RiskError::Static("question is not from a template"))?;
    Ok(rest.to_string())
}

fn main() {
    black_box(template_name as fn(&String) -> Result<String, RiskError>);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_template_prefix() {
        match template_name(&"template:btc-up".to_string()) {
            Ok(rest) => assert_eq!(rest, "btc-up"),
            Err(_) => panic!("expected Ok"),
        }
        match template_name(&"template:".to_string()) {
            Ok(rest) => assert!(rest.is_empty()),
            Err(_) => panic!("expected Ok"),
        }
    }

    #[test]
    fn rejects_other_names() {
        for name in ["btc-up", "template", "Template:x", ""] {
            match template_name(&name.to_string()) {
                Err(RiskError::Static(m)) => assert_eq!(m, "question is not from a template"),
                _ => panic!("expected Static error for {name}"),
            }
        }
        assert_eq!(std::mem::size_of::<RiskError>(), 0x78);
    }
}
