#![forbid(unsafe_code)]
//! Stand-in for the 256-bit integer of `primitive-types` 0.12.2 (big-endian conversion only).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);
impl U256 {
    pub fn from_big_endian(slice: &[u8]) -> Self {
        assert!(slice.len() <= 32);
        let mut whole = [0; 32];
        whole[32 - slice.len()..32].copy_from_slice(slice);
        let mut out = [0; 4];
        for i in 0..4 { out[3 - i] = u64::from_be_bytes(whole[8 * i..][..8].try_into().unwrap()); }
        U256(out)
    }
}
impl From<&[u8]> for U256 { fn from(b: &[u8]) -> Self { Self::from_big_endian(b) } }

/// Error of the wire conversions. The target's has 418 tags, 112 bytes and owned payloads; names are stand-ins.
#[rustfmt::skip]
#[allow(dead_code)]
#[repr(u16)]
pub enum WireError { E0, E1(u64), E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E16, E17, E18, E19, E20, E21, E22, E23, E24, E25, E26, E27, E28, E29, E30, E31, E32, E33, E34, E35, E36, E37, E38, E39, E40, E41, E42, E43, E44, E45, E46, E47, E48, E49, E50, E51, E52, E53, E54, E55, E56, E57, E58, E59, E60, E61, E62, E63, E64, E65, E66, E67, E68, E69, E70, E71, E72, E73, E74, E75, E76, E77, E78, E79, E80, E81, E82, E83, E84, E85, E86, E87, E88, E89, E90, E91, E92, E93, E94, E95, E96, E97, E98, E99, E100, E101, E102, E103, E104, E105, E106, E107, E108, E109, E110, E111, E112, E113, E114, E115, E116, E117, E118, E119, E120, E121, E122, E123, E124, E125, E126, E127, E128, E129, E130, E131, E132, E133, E134, E135, E136, E137, E138, E139, E140, E141, E142, E143, E144, E145, E146, E147, E148, E149, E150, E151, E152, E153, E154, E155, E156, E157, E158, E159, E160, E161, E162, E163, E164, E165, E166, E167, E168, E169, E170, E171, E172, E173, E174, E175, E176, E177, E178, E179, E180, E181, E182(u32), E183, E184, E185, E186, E187, E188, E189, E190, E191, E192, E193, E194, E195, E196, E197, E198, E199, E200, E201, E202, E203, E204, E205, E206, E207, E208, E209, E210, E211, E212, E213, E214, E215, E216, E217, E218, E219, E220, E221, E222, E223, E224, E225, E226, E227, E228, E229, E230, E231, E232, E233, E234, E235, E236, E237, E238, E239, E240, E241, E242, E243, E244, E245, E246, E247, E248, E249, E250, E251, E252, E253, E254, E255, E256, E257, E258, E259, E260, E261, E262, E263, E264, E265, E266, E267, E268, E269, E270, E271, E272, E273, E274, E275, E276, E277, E278, E279, E280, E281, E282, E283, E284, E285, E286, E287, E288, E289, E290, E291, E292, E293, E294, E295, E296, E297, E298, E299, E300(String), E301(Vec<String>), E302(String, String), E303(u64, String), E304(Vec<u64>, String), E305(Vec<(String, u64)>), E306([u64; 13]), E307(u128), E308, E309, E310, E311, E312, E313, E314, E315, E316, E317, E318, E319, E320, E321, E322, E323, E324, E325, E326, E327, E328, E329, E330, E331, E332, E333, E334, E335, E336, E337, E338, E339, E340, E341, E342, E343, E344, E345, E346, E347, E348, E349, E350, E351, E352, E353, E354, E355, E356, E357, E358, E359, E360, E361, E362, E363, E364, E365, E366, E367, E368, E369, E370, E371, E372, E373, E374, E375, E376, E377, E378, E379, E380, E381, E382, E383, E384, E385, E386, E387, E388, E389, E390, E391, E392, E393, E394, E395, E396, E397, E398, E399, E400, E401, E402, E403, E404, E405, E406, E407, E408, E409, E410, E411, E412, E413, E414, E415, E416, E417 }
impl WireError {
    fn parts(&self) -> (u16, u64) {
        match self {
            Self::E1(n) => (1, *n),
            Self::E182(n) => (182, *n as u64),
            Self::E300(s) => (300, s.len() as u64),
            Self::E301(s) => (301, s.len() as u64),
            _ => (0, 0),
        }
    }
}
impl core::fmt::Display for WireError {
    #[inline(never)]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (code, value) = self.parts();
        write!(f, "{code} {value}")
    }
}
/// Decimal text to a scaled integer.
#[inline(never)]
pub fn parse(text: String) -> Result<u64, WireError> {
    text.parse().map_err(|_| WireError::E1(text.len() as u64))
}
/// One validator of a bridge set, written as `power-validator-signer`; the target converts the text
/// in a function of another crate, called through the GOT.
#[derive(serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(try_from = "String")]
pub struct ValidatorProfile { pub power: u64, pub validator: [u8; 20], pub signer: [u8; 20] }
impl TryFrom<String> for ValidatorProfile {
    type Error = WireError;
    #[inline(never)]
    fn try_from(text: String) -> Result<Self, WireError> { profile(text) }
}
fn address(text: &str) -> Option<[u8; 20]> {
    let text = text.strip_prefix("0x").unwrap_or(text);
    if text.len() != 40 { return None; }
    let mut out = [0; 20];
    for (i, b) in out.iter_mut().enumerate() { *b = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?; }
    Some(out)
}
/// Text `power-validator-signer` to a profile.
#[inline(always)]
fn profile(text: String) -> Result<ValidatorProfile, WireError> {
    let parts: Vec<&str> = text.split('-').collect();
    if parts.len() != 3 { return Err(WireError::E341); }
    let power = parts[0].parse().map_err(|_| WireError::E340)?;
    let validator = address(parts[1]).ok_or(WireError::E187)?;
    let signer = address(parts[2]).ok_or(WireError::E187)?;
    Ok(ValidatorProfile { power, validator, signer })
}
