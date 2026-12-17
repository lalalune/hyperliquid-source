use serde::Serialize;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod unvalidated {
use serde::Serialize;
#[derive(Serialize)]
pub struct Unvalidated<T>(pub T);
}
pub mod spot {
use serde::Serialize;
#[derive(Serialize)]
pub struct Token(pub u64);
use crate::unvalidated::*;
#[derive(Serialize)]
pub enum SpotDeployAction {
    #[serde(rename = "enableQuoteToken")] V0 { token: Unvalidated<Token>, x0: u64 },
    #[serde(rename = "revokeFreezePrivilege")] V1 { token: Unvalidated<Token>, x1: u64 },
    #[serde(rename = "enableFreezePrivilege")] V2 { token: Unvalidated<Token>, x2: u64 },
    #[serde(rename = "disableQuoteToken")] V3 { token: Unvalidated<Token>, x3: u64 },
    #[serde(rename = "setDeployerTradingFeeShare")] V4 { token: Unvalidated<Token>, x4: u64 },
    #[serde(rename = "freezeUser")] V5 { token: Unvalidated<Token>, x5: u64 },
    #[serde(rename = "setFullName")] V6 { token: Unvalidated<Token>, x6: u64 },
    #[serde(rename = "registerHyperliquidity")] V7 { token: Unvalidated<Token>, x7: u64 },
    #[serde(rename = "requestEvmContract")] V8 { token: Unvalidated<Token>, x8: u64 },
    #[serde(rename = "setTokenAnnotation")] V9 { token: Unvalidated<Token>, x9: u64 },
    #[serde(rename = "genesis")] V10 { token: Unvalidated<Token>, x10: u64 },
    #[serde(rename = "userGenesis")] V11 { token: Unvalidated<Token>, x11: u64 },
}
}
pub mod other {
use serde::Serialize;
use crate::unvalidated::*; use crate::spot::Token;
#[derive(Serialize)]
pub enum Other {
    #[serde(rename = "w0")] W0 { token: Unvalidated<Token>, a: Unvalidated<Token> },
    #[serde(rename = "w1")] W1 { token: Unvalidated<Token>, a: Unvalidated<Token> },
    #[serde(rename = "w2")] W2 { token: Unvalidated<Token>, a: Unvalidated<Token> },
    #[serde(rename = "w3")] W3 { token: Unvalidated<Token>, a: Unvalidated<Token> },
    #[serde(rename = "w4")] W4 { token: Unvalidated<Token>, a: Unvalidated<Token> },
    #[serde(rename = "w5")] W5 { token: Unvalidated<Token>, a: Unvalidated<Token> },
    #[serde(rename = "w6")] W6 { token: Unvalidated<Token>, a: Unvalidated<Token> },
    #[serde(rename = "w7")] W7 { token: Unvalidated<Token>, a: Unvalidated<Token> },
    #[serde(rename = "w8")] W8 { token: Unvalidated<Token>, a: Unvalidated<Token> },
    #[serde(rename = "w9")] W9 { token: Unvalidated<Token>, a: Unvalidated<Token> },
}
}
pub mod action {
use serde::Serialize;
use crate::spot::*;
use crate::other::*;
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum Action {
    #[serde(rename = "spotDeploy")] SpotDeploy(SpotDeployAction),
    #[serde(rename = "other")] Other(Other),
}
}
use unvalidated::*; use spot::*; use other::*; use action::*;
#[inline(never)]
pub fn a(v: &Action) -> Vec<u8> { serde_json::to_vec(v).unwrap() }
#[inline(never)]
pub fn b(v: &Action) -> Vec<u8> { serde_json::to_vec_pretty(v).unwrap() }
#[inline(never)]
pub fn c(v: &Action) -> Vec<u8> { rmp_serde::to_vec_named(v).unwrap() }
#[inline(never)]
pub fn d(v: &Action) -> Vec<u8> { rmp_serde::to_vec(v).unwrap() }
fn main() {
    let n = std::hint::black_box(std::env::args().count() as u64);
    let v = Action::SpotDeploy(match n % 12 {
        0 => SpotDeployAction::V0 { token: Unvalidated(Token(n)), x0: n },
        1 => SpotDeployAction::V1 { token: Unvalidated(Token(n)), x1: n },
        2 => SpotDeployAction::V2 { token: Unvalidated(Token(n)), x2: n },
        3 => SpotDeployAction::V3 { token: Unvalidated(Token(n)), x3: n },
        4 => SpotDeployAction::V4 { token: Unvalidated(Token(n)), x4: n },
        5 => SpotDeployAction::V5 { token: Unvalidated(Token(n)), x5: n },
        6 => SpotDeployAction::V6 { token: Unvalidated(Token(n)), x6: n },
        7 => SpotDeployAction::V7 { token: Unvalidated(Token(n)), x7: n },
        8 => SpotDeployAction::V8 { token: Unvalidated(Token(n)), x8: n },
        9 => SpotDeployAction::V9 { token: Unvalidated(Token(n)), x9: n },
        10 => SpotDeployAction::V10 { token: Unvalidated(Token(n)), x10: n },
        11 => SpotDeployAction::V11 { token: Unvalidated(Token(n)), x11: n },
        _ => unreachable!(),
    });
    let w = Action::Other(match n % 10 {
        0 => Other::W0 { token: Unvalidated(Token(n)), a: Unvalidated(Token(n + 1)) },
        1 => Other::W1 { token: Unvalidated(Token(n)), a: Unvalidated(Token(n + 1)) },
        2 => Other::W2 { token: Unvalidated(Token(n)), a: Unvalidated(Token(n + 1)) },
        3 => Other::W3 { token: Unvalidated(Token(n)), a: Unvalidated(Token(n + 1)) },
        4 => Other::W4 { token: Unvalidated(Token(n)), a: Unvalidated(Token(n + 1)) },
        5 => Other::W5 { token: Unvalidated(Token(n)), a: Unvalidated(Token(n + 1)) },
        6 => Other::W6 { token: Unvalidated(Token(n)), a: Unvalidated(Token(n + 1)) },
        7 => Other::W7 { token: Unvalidated(Token(n)), a: Unvalidated(Token(n + 1)) },
        8 => Other::W8 { token: Unvalidated(Token(n)), a: Unvalidated(Token(n + 1)) },
        9 => Other::W9 { token: Unvalidated(Token(n)), a: Unvalidated(Token(n + 1)) },
        _ => unreachable!(),
    });
    println!("{} {} {} {}", a(&v).len() + a(&w).len(), b(&v).len() + b(&w).len(), c(&v).len() + c(&w).len(), d(&w).len() + d(&v).len());
}
