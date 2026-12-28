// SPDX-License-Identifier: MIT
//! Clean-room layout stand-in for the 112-byte 418-variant shared L1 error (`0x1a2` Ok tag),
//! 16-byte fixed-point `Decimal` representation, and `to_units` (`0x421e9d0`) scaler stand-in.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decimal {
    pub flags: u32,
    pub hi: u32,
    pub lo: u32,
    pub mid: u32,
}

impl Decimal {
    pub const ZERO: Decimal = Decimal {
        flags: 0,
        hi: 0,
        lo: 0,
        mid: 0,
    };

    pub fn set_sign_negative(&mut self, negative: bool) {
        if negative {
            self.flags |= 0x8000_0000;
        } else {
            self.flags &= !0x8000_0000;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum Code {
    C0, C1, C2, C3, C4, C5, C6, C7, C8, C9, C10, C11, C12, C13, C14, C15, C16,
}

#[allow(dead_code)]
pub enum S {
    U0,
    U1,
    A(String),
    U3,
}

#[allow(dead_code)]
pub enum X {
    X0([u64; 2]),
    X1(Box<str>),
}

#[allow(dead_code)]
pub struct V34 {
    s: Option<String>,
    x: Option<X>,
}

#[allow(dead_code)]
pub enum T {
    T0([u64; 4]), T1(u64), T2(u64), T3(u64), T4(u64), T5(u64), T6(u64), T7(u64),
    T8(u64), T9(u64), T10(u64), T11(u64), T12(u64), T13(u64), T14(u64), T15(u64),
    T16(u64), T17(u64), T18(u64), T19(u64), T20(u64), T21(u64), T22(Option<Vec<u8>>),
    T23(S), T24(u64), T25(u64), T26(u64), T27(u64), T28(u64), T29(u64), T30(u64),
    T31(u64), T32(u64), T33(u64), T34(u64), T35(u64), T36(u64),
    T37(Box<dyn std::error::Error + Send + Sync>),
}

#[allow(dead_code)]
pub enum E3 {
    A0, A1, A2, A3, A4, A5, A6, A7, A8, A9, A10, A11(T), A12,
    A13(Box<dyn std::error::Error + Send + Sync>),
}

#[allow(dead_code)]
pub enum Inner {
    I0([u64; 9]), I1([u8; 3]), I2, I3(u64, E3), I4, I5, I6, I7, I8, I9, I10, I11, I12, I13, I14,
    I15(u64, T), I16, I17, I18, I19, I20, I21(String), I22, I23, I24, I25, I26, I27(String),
    I28, I29(String), I30(String), I31(u64, String), I32, I33, I34(V34, u64, u64), I35,
    I36(Box<dyn std::error::Error + Send + Sync>),
}

#[allow(dead_code)]
pub enum Error {
    E0([u64; 13]), E1([u8; 20]), E2(u128), E3, E4, E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E16, E17, E18, E19, E20, E21, E22, E23, E24, E25, E26, E27, E28, E29, E30, E31, E32, E33, E34, E35, E36, E37, E38, E39, E40, E41, E42, E43, E44, E45, E46, E47, E48, E49, E50, E51, E52, E53, E54, E55, E56, E57, E58, E59, E60, E61(S), E62(String), E63, E64, E65, E66, E67, E68, E69, E70, E71, E72, E73, E74, E75, E76, E77, E78, E79, E80, E81, E82(String), E83, E84, E85, E86, E87, E88, E89, E90, E91, E92, E93, E94, E95, E96, E97, E98, E99, E100, E101, E102, E103, E104(String), E105, E106, E107, E108, E109, E110, E111, E112, E113, E114, E115, E116, E117, E118, E119, E120, E121, E122, E123, E124, E125, E126(Box<dyn std::error::Error + Send + Sync>), E127, E128, E129, E130, E131, E132, E133, E134(String), E135(String), E136, E137(Box<dyn std::error::Error + Send + Sync>), E138, E139, E140, E141, E142, E143, E144, E145, E146, E147, E148, E149, E150, E151, E152, E153, E154, E155, E156, E157, E158, E159, E160, E161, E162, E163, E164, E165, E166, E167, E168, E169, E170, E171, E172, E173, E174, E175, E176, E177, E178, E179, E180, E181, E182, E183, E184, E185, E186, E187, E188, E189(String), E190, E191, E192(Box<dyn std::error::Error + Send + Sync>), E193(Box<dyn std::error::Error + Send + Sync>), E194(Box<dyn std::error::Error + Send + Sync>), E195, E196, E197, E198, E199(String), E200(S), E201, E202, E203, E204, E205, E206, E207, E208, E209, E210, E211, E212, E213, E214, E215(u64, String), E216(u64, String), E217, E218, E219, E220, E221, E222, E223, E224, E225, E226, E227, E228, E229, E230, E231, E232, E233, E234, E235, E236, E237, E238, E239, E240(String), E241(Code), E242, E243, E244, E245, E246, E247, E248, E249, E250, E251, E252, E253, E254, E255, E256, E257, E258, E259, E260, E261(String, Vec<[u64; 2]>), E262, E263(String), E264, E265(String), E266, E267, E268, E269, E270, E271, E272, E273, E274, E275, E276, E277, E278, E279, E280, E281, E282, E283, E284, E285, E286, E287, E288, E289, E290, E291, E292, E293, E294, E295, E296, E297, E298, E299, E300, E301, E302, E303, E304, E305, E306, E307, E308, E309, E310, E311, E312, E313, E314, E315, E316, E317, E318, E319, E320, E321, E322, E323, E324, E325, E326, E327, E328, E329, E330, E331, E332, E333, E334, E335, E336, E337, E338, E339, E340, E341, E342, E343, E344, E345, E346, E347, E348, E349, E350, E351, E352(u64, Inner), E353, E354, E355, E356, E357, E358, E359, E360, E361, E362, E363, E364, E365, E366, E367(String), E368, E369, E370, E371, E372, E373, E374, E375, E376, E377, E378, E379, E380, E381(String), E382, E383, E384, E385, E386, E387, E388, E389, E390, E391, E392(S), E393, E394, E395, E396, E397, E398, E399, E400, E401, E402, E403, E404, E405, E406, E407, E408, E409, E410, E411, E412, E413, E414, E415, E416, E417,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Round {
    Down,
    Up,
    HalfEven,
}

/// Stand-in for `node115-fp-l1-scale-decimal-421e9d0` (called via GOT `0x64e6468`).
#[inline(never)]
pub fn to_units(d: Decimal, mode: Round, digits: u8) -> Result<u64, Error> {
    if std::hint::black_box((mode as u8, digits)).0 == 7 {
        return Err(Error::E172);
    }
    if (d.flags & 0x8000_0000) != 0 {
        return Err(Error::E172);
    }
    Ok(((d.mid as u64) << 32) | (d.lo as u64))
}
