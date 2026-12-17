// SPDX-License-Identifier: MIT
// Independent semantic probe: the observed 25 hardfork discriminants and names.
#![no_std]
#[repr(u8)]
pub enum Fork {
    Frontier, Homestead, Dao, Tangerine, SpuriousDragon, Byzantium,
    Constantinople, Petersburg, Istanbul, MuirGlacier, Berlin, London,
    ArrowGlacier, GrayGlacier, Paris, Shanghai, Cancun, Prague, Osaka,
    Bpo1, Bpo2, Bpo3, Bpo4, Bpo5, Amsterdam,
}
#[no_mangle]
pub fn fork_name(f: &Fork) -> &'static str {
    match f {
        Fork::Frontier => "Frontier", Fork::Homestead => "Homestead",
        Fork::Dao => "Dao", Fork::Tangerine => "Tangerine",
        Fork::SpuriousDragon => "SpuriousDragon", Fork::Byzantium => "Byzantium",
        Fork::Constantinople => "Constantinople", Fork::Petersburg => "Petersburg",
        Fork::Istanbul => "Istanbul", Fork::MuirGlacier => "MuirGlacier",
        Fork::Berlin => "Berlin", Fork::London => "London",
        Fork::ArrowGlacier => "ArrowGlacier", Fork::GrayGlacier => "GrayGlacier",
        Fork::Paris => "Paris", Fork::Shanghai => "Shanghai",
        Fork::Cancun => "Cancun", Fork::Prague => "Prague", Fork::Osaka => "Osaka",
        Fork::Bpo1 => "Bpo1", Fork::Bpo2 => "Bpo2", Fork::Bpo3 => "Bpo3",
        Fork::Bpo4 => "Bpo4", Fork::Bpo5 => "Bpo5", Fork::Amsterdam => "Amsterdam",
    }
}
