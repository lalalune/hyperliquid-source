//! Stand-ins for the functions that the target calls through slots. Never
//! compared.
use std::cell::Cell;
use std::hint::black_box;
use std::panic::Location;

pub type User = [u8; 20];

/// The target's errors have a 16-bit tag below 0x1a2 and take 112 bytes.
/// Variants are named by tag. Only their count and the largest payload matter.
#[rustfmt::skip]
pub enum Error {
    E0, E1, E2, E3, E4, E5, E6, E7, E8, E9, EA, EB,
    EC, ED, EE, EF, E10, E11, E12, E13, E14, E15, E16, E17,
    E18, E19, E1A, E1B, E1C, E1D, E1E, E1F, E20, E21, E22, E23,
    E24, E25, E26, E27, E28, E29, E2A, E2B, E2C, E2D, E2E, E2F,
    E30, E31, E32, E33, E34, E35, E36, E37, E38, E39, E3A, E3B,
    E3C, E3D, E3E, E3F, E40, E41, E42, E43, E44, E45, E46, E47,
    E48, E49, E4A, E4B, E4C, E4D, E4E, E4F, E50, E51, E52, E53,
    E54, E55, E56, E57, E58, E59, E5A, E5B, E5C, E5D, E5E, E5F,
    E60, E61, E62, E63, E64, E65, E66, E67, E68, E69, E6A, E6B,
    E6C, E6D, E6E, E6F, E70, E71, E72, E73, E74, E75, E76, E77,
    E78, E79, E7A, E7B, E7C, E7D, E7E, E7F, E80, E81, E82, E83,
    E84, E85, E86, E87, E88, E89, E8A, E8B, E8C, E8D, E8E, E8F,
    E90, E91, E92, E93, E94, E95, E96, E97, E98, E99, E9A, E9B,
    E9C, E9D, E9E, E9F, EA0, EA1, EA2, EA3, EA4, EA5, EA6, EA7,
    EA8, EA9, EAA, EAB, EAC, EAD, EAE, EAF, EB0, EB1, EB2, EB3,
    EB4, EB5, EB6, EB7, EB8, EB9, EBA, EBB, EBC, EBD, EBE, EBF,
    EC0, EC1, EC2, EC3, EC4, EC5, EC6, EC7, EC8, EC9, ECA, ECB,
    ECC, ECD, ECE, ECF, ED0, ED1, ED2, ED3, ED4, ED5, ED6, ED7,
    ED8, ED9, EDA, EDB, EDC, EDD, EDE, EDF, EE0, EE1, EE2, EE3,
    EE4, EE5, EE6, EE7, EE8, EE9, EEA, EEB, EEC, EED, EEE, EEF,
    EF0, EF1, EF2, EF3, EF4, EF5, EF6, EF7, EF8, EF9, EFA, EFB,
    EFC, EFD, EFE, EFF, E100, E101, E102, E103, E104, E105, E106, E107,
    E108, E109, E10A, E10B, E10C, E10D, E10E, E10F, E110, E111, E112, E113,
    E114, E115, E116, E117, E118, E119, E11A, E11B, E11C, E11D, E11E, E11F,
    E120, E121, E122, E123, E124, E125, E126, E127, E128, E129, E12A, E12B,
    E12C, E12D, E12E, E12F, E130, E131, E132, E133, E134, E135, E136, E137,
    E138, E139, E13A, E13B, E13C, E13D, E13E, E13F, E140, E141, E142, E143,
    E144, E145, E146, E147, E148, E149, E14A, E14B, E14C, E14D, E14E, E14F,
    E150, E151, E152, E153, E154, E155, E156, E157, E158, E159, E15A, E15B,
    E15C, E15D, E15E, E15F, E160, E161, E162, E163, E164, E165, E166, E167,
    E168, E169, E16A, E16B, E16C, E16D, E16E, E16F, E170, E171, E172, E173,
    E174, E175, E176, E177, E178, E179, E17A, E17B, E17C, E17D, E17E, E17F,
    E180, E181, E182, E183, E184, E185, E186, E187, E188, E189, E18A, E18B,
    E18C, E18D, E18E, E18F, E190, E191, E192, E193, E194, E195, E196, E197,
    E198, E199, E19A, E19B, E19C, E19D, E19E, E19F, E1A0,
    E1A1(u16, [u128; 6]),
}

thread_local! {
    /// The last amount transferred.
    pub static MOVED: Cell<i64> = const { Cell::new(0) };
}

/// 0x4524e40, the saturation event.
#[inline(never)]
pub fn event(code: u64, location: &'static Location<'static>) {
    black_box((code, location));
}

/// 0x447d1d0. The stand-in fails for asset 10,000 and otherwise records the
/// amount.
#[inline(never)]
pub fn transfer(state: usize, user: &User, asset: u64, amount: i64) -> Result<(), Error> {
    black_box((state, user, asset, amount));
    if asset == 10_000 {
        return Err(Error::E1A1(1, black_box([2; 6])));
    }
    MOVED.set(amount);
    Ok(())
}
