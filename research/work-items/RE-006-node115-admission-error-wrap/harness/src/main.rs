//! Error wrap used by order admission in node 115 (0x2894640, 0x517a600).
//! Observed: the helper takes an inner error by pointer (32 bytes, a String
//! variant plus unit variants), asks the external asset id of a spot index
//! (callee kind 1, here external_id) and writes outer variant 0xc8 = 200
//! { asset at +4, inner at +8 } through the out pointer. The outer enum has
//! a u16 tag (0x1a2 = 418 is its last variant seen in the caller).
//! The callee body, the variant names and the other variants are stand-ins.
#![allow(dead_code)]
pub mod meta {
    pub struct Tok { pub a: u64, pub b: u64, pub c: u64, pub d: u64 }
    pub struct Meta { pub x: u64, pub toks: Vec<Tok>, pub pad: [u64; 5], pub y: u64 }
    #[inline(never)]
    pub(crate) fn external_id(kind: usize, idx: usize, m: &Meta) -> u32 {
        if kind == 1 { (m.toks[idx].a as u32).wrapping_add(10000) } else { idx as u32 + m.y as u32 }
    }
}
pub mod inner {
    pub enum Inner { Msg(String, u64), U0, U1, U2, U3, U4, U5, U6, U7, U8, U9, U10, U11, U12, U13, U14, U15, U16, U17, U18, U19, U20, U21, U22, U23 }
}
use inner::Inner;
use meta::*;
pub enum Res { E0, E1(u8), E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E16, E17, E18, E19, E20, E21, E22, E23, E24, E25, E26, E27, E28, E29, E30, E31, E32, E33, E34, E35, E36, E37, E38, E39, E40, E41, E42, E43, E44, E45, E46, E47, E48, E49, E50, E51, E52, E53, E54, E55, E56, E57, E58, E59, E60, E61, E62, E63, E64, E65, E66, E67, E68, E69, E70, E71, E72, E73, E74, E75, E76, E77, E78, E79, E80, E81, E82, E83, E84, E85, E86, E87, E88, E89, E90, E91, E92, E93, E94, E95, E96, E97, E98, E99, E100, E101, E102, E103, E104, E105, E106, E107, E108, E109, E110, E111, E112, E113, E114, E115, E116, E117, E118, E119, E120, E121, E122, E123, E124, E125, E126, E127, E128, E129, E130, E131, E132, E133, E134, E135, E136, E137, E138, E139, E140, E141, E142, E143, E144, E145, E146, E147, E148, E149, E150, E151, E152, E153, E154, E155, E156, E157, E158, E159, E160, E161, E162, E163, E164, E165, E166, E167, E168, E169, E170, E171, E172, E173, E174, E175, E176, E177, E178, E179, E180, E181, E182, E183, E184, E185, E186, E187, E188, E189, E190, E191, E192, E193, E194, E195, E196, E197, E198, E199, A { e: Inner, asset: u32 }, E201, E202, E203, E204, E205, E206, E207, E208, E209, E210, E211, E212, E213, E214, E215, E216, E217, E218, E219, E220, E221, E222, E223, E224, E225, E226, E227, E228, E229, E230, E231, E232, E233, E234, E235, E236, E237, E238, E239, E240, E241, E242, E243, E244, E245, E246, E247, E248, E249, E250, E251, E252, E253, E254, E255, E256, E257, E258, E259, E260, E261, E262, E263, E264, E265, E266, E267, E268, E269, E270, E271, E272, E273, E274, E275, E276, E277, E278, E279, E280, E281, E282, E283, E284, E285, E286, E287, E288, E289, E290, E291, E292, E293, E294, E295, E296, E297, E298, E299, E300, E301, E302, E303, E304, E305, E306, E307, E308, E309, E310, E311, E312, E313, E314, E315, E316, E317, E318, E319, E320, E321, E322, E323, E324, E325, E326, E327, E328, E329, E330, E331, E332, E333, E334, E335, E336, E337, E338, E339, E340, E341, E342, E343, E344, E345, E346, E347, E348, E349, E350, E351, E352, E353, E354, E355, E356, E357, E358, E359, E360, E361, E362, E363, E364, E365, E366, E367, E368, E369, E370, E371, E372, E373, E374, E375, E376, E377, E378, E379, E380, E381, E382, E383, E384, E385, E386, E387, E388, E389, E390, E391, B { e: Inner, asset: u32 }, E393, E394, E395, E396, E397, E398, E399, E400, E401, E402, E403, E404, E405, E406, E407, E408, E409, E410, E411, E412, E413, E414, E415, E416, E417, Ok(u64) }
#[inline(never)]
fn wrap(idx: usize, m: &Meta, e: Inner) -> Res {
    Res::A { e, asset: external_id(1, idx, m) }
}
#[inline(never)]
fn admit(idx: usize, m: &Meta, e: Option<Inner>) -> Res {
    match e { Some(e) => wrap(idx, m, e), None => Res::Ok(idx as u64) }
}

use std::hint::black_box;
#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let m: &meta::Meta = black_box(unsafe { &*(8 as *const meta::Meta) });
    let r = admit(black_box(3), m, black_box(Some(inner::Inner::Msg(String::from("x"), 1))));
    black_box(&r);
}
