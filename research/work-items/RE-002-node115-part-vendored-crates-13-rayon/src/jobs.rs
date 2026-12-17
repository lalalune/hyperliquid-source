//! Independent rayon workloads whose job layouts follow the argument and result sizes seen in node 115.
//! The element types are stand-ins: a match fixes size, alignment and drop shape, not the node type.
use rayon::prelude::*;
use std::hint::black_box as bb;

pub type A20 = [u32; 5];
#[allow(dead_code)]
pub enum Act { One(Vec<u8>, Vec<[u8; 16]>), Two(Box<dyn Fn() + Send + Sync>), Three([u128; 6]),
    A(Vec<u32>, u8), B(Vec<[u64; 3]>, Option<String>), C(Vec<Vec<u8>>), D(Vec<(String, u64)>), E(String, String), F(Box<[u64; 9]>), G(Vec<[u64; 6]>, Vec<u64>), H(Option<Vec<u16>>),
    U0, U1, U2, U3, U4, U5, U6, U7, U8, U9, U10, U11, U12, U13, U14, U15, U16, U17, U18, U19, U20, U21, U22, U23, U24, U25, U26, U27, U28, U29, U30, U31, U32, U33, U34, U35, U36, U37, U38, U39, U40, U41, U42, U43, U44, U45, U46, U47, U48, U49, U50, U51, U52, U53, U54, U55, U56, U57, U58, U59, U60, U61, U62, U63, U64, U65, U66, U67, U68, U69, U70, U71, U72, U73, U74, U75, U76, U77, U78, U79, U80, U81, U82, U83, U84, U85, U86, U87, U88, U89, U90, U91, U92, U93, U94, U95, U96, U97, U98, U99, U100, U101, U102, U103, U104, U105, U106, U107, U108, U109, U110, U111, U112, U113, U114, U115, U116, U117, U118, U119, U120, U121, U122, U123, U124, U125, U126, U127, U128, U129, U130, U131, U132, U133, U134, U135, U136, U137, U138, U139, U140, U141, U142, U143, U144, U145, U146, U147, U148, U149, U150, U151, U152, U153, U154, U155, U156, U157, U158, U159, U160, U161, U162, U163, U164, U165, U166, U167, U168, U169, U170, U171, U172, U173, U174, U175, U176, U177, U178, U179, U180, U181, U182, U183, U184, U185, U186, U187, U188, U189, U190, U191, U192, U193, U194, U195, U196, U197, U198, U199, U200, U201, U202, U203, U204, U205, U206, U207, U208, U209, U210, U211, U212, U213, U214, U215, U216, U217, U218, U219, U220, U221, U222, U223, U224, U225, U226, U227, U228, U229, U230, U231, U232, U233, U234, U235, U236, U237, U238, U239, U240, U241, U242, U243, U244, U245, U246, U247, U248, U249, U250, U251, U252, U253, U254, U255, U256, U257, U258, U259, U260, U261, U262, U263, U264, U265, U266, U267, U268, U269, U270, U271, U272, U273, U274, U275, U276, U277, U278, U279, U280, U281, U282, U283, U284, U285, U286, U287, U288, U289, U290, U291, U292, U293, U294, U295, U296, U297, U298, U299, U300, U301, U302, U303, U304, U305, U306, U307, U308, U309, U310, U311, U312, U313, U314, U315, U316, U317, U318, U319, U320, U321, U322, U323, U324, U325, U326, U327, U328, U329, U330, U331, U332, U333, U334, U335, U336, U337, U338, U339, U340, U341, U342, U343, U344, U345, U346, U347, U348, U349, U350, U351, U352, U353, U354, U355, U356, U357, U358, U359, U360, U361, U362, U363, U364, U365, U366, U367, U368, U369, U370, U371, U372, U373, U374, U375, U376, U377, U378, U379, U380, U381, U382, U383, U384, U385, U386, U387, U388, U389, U390, U391, U392, U393, U394, U395, U396, U397, U398, U399, U400, U401, U402, U403, U404, U405, U406 }
#[derive(Clone, Copy, Debug)]
pub enum E4 { A, B, C, D }
pub struct Src { pub t: u64, pub v: Vec<Act> }
#[repr(C)]
pub struct Big { pub w: [u64; 4], pub a: Option<Act> }
#[repr(C)]
pub struct Big2 { pub a: Option<Act>, pub w: [u64; 4] }
pub struct Dst { pub t: u64, pub v: Vec<Big> }

#[inline(never)]
pub fn addrs(s: &[[u64; 6]], k: &u64, m: &u32) -> Vec<A20> {
    s.par_iter().filter(|x| bb(x[0]) > *k).map(|x| [bb(x[1]) as u32 ^ *m; 5]).collect()
}
#[inline(never)]
pub fn addrs_fm(s: &[[u64; 6]], k: &u64) -> Vec<A20> {
    s.par_iter().filter_map(|x| if bb(x[0]) > *k { Some([x[1] as u32; 5]) } else { None }).collect()
}
#[inline(never)]
pub fn drain(s: Vec<Src>, k: &u64) -> Vec<Dst> {
    s.into_par_iter().map(|x| Dst { t: x.t ^ *k, v: x.v.into_iter().map(|a| Big { w: [bb(1); 4], a: Some(a) }).collect() }).collect()
}
#[inline(never)]
pub fn zipped(p: &[[u64; 3]], s: Vec<Option<Act>>, k: &u64) -> Vec<Big2> {
    p.par_iter().zip(s.into_par_iter()).enumerate().map(|(i, (a, b))| Big2 { w: [a[0], *k, i as u64, 0], a: b }).collect()
}
#[inline(never)]
pub fn all(p: &[[u64; 3]], q: &[[u64; 2]], k: &u64) -> Result<(), E4> {
    p.par_iter().zip(q.par_iter()).try_for_each(|(a, b)| if bb(a[0]) == b[0] + *k { Ok(()) } else if a[1] > 4 { Err(E4::A) } else { Err(bb(E4::C)) })
}
macro_rules! pair { ($n:ident, $a:ty, $b:ty, $e:ty, $w:expr) => {
    #[inline(never)]
    pub fn $n(p: [&u64; $w], q: [&u64; $w]) -> ($a, $b) {
        rayon::join(move || { let mut v = <$a>::default(); for x in p { v.extend([<$e>::default()].into_iter().take(bb(*x) as usize)); } v },
                    move || { let mut v = <$b>::default(); for x in q { v.extend([<$e>::default()].into_iter().take(bb(*x) as usize)); } v })
    }
} }
pair!(p4a, Vec<[u64; 4]>, Vec<[u64; 4]>, [u64; 4], 4);
pair!(p4b, Vec<[u32; 5]>, Vec<[u32; 5]>, [u32; 5], 4);
pair!(p4c, std::collections::LinkedList<Vec<u64>>, std::collections::LinkedList<Vec<u64>>, Vec<u64>, 4);


macro_rules! sized { ($n:ident, $w:expr, $s:expr) => {
    pub mod $n {
        use super::*;
        type T = [u64; $w];
        type S = [u64; $s];
        #[inline(never)]
        pub fn fmc(s: &[S], k: &u64, m: &u64) -> Vec<T> { s.par_iter().filter(|x| bb(x[0]) > *k).map(|x| [bb(x[$s - 1]) ^ *m; $w]).collect() }
        #[inline(never)]
        pub fn mc(s: &[S], k: &u64) -> Vec<T> { s.par_iter().map(|x| [bb(x[0]) ^ *k; $w]).collect() }
        #[inline(never)]
        pub fn own(s: Vec<S>, k: &u64) -> Vec<T> { s.into_par_iter().map(|x| [bb(x[0]) ^ *k; $w]).collect() }
        #[inline(never)]
        pub fn each(s: &mut [S], k: &u64) { s.par_iter_mut().for_each(|x| x[0] = bb(*k)) }
        #[inline(never)]
        pub fn red(s: &[S], k: &u64) -> u64 { s.par_iter().map(|x| bb(x[0]) ^ *k).reduce(|| 0, |a, b| a.wrapping_add(b)) }
        #[inline(never)]
        pub fn sort(s: &mut [S]) { s.par_sort_unstable_by(|a, b| a[0].cmp(&b[0])) }
        #[inline(never)]
        pub fn sorts(s: &mut [S]) { s.par_sort_by(|a, b| a[0].cmp(&b[0])) }
        pub fn go(n: usize) {
            let mut s = vec![[1u64; $s]; n];
            bb(fmc(&s, &bb(1), &bb(2))); bb(mc(&s, &bb(1))); bb(own(s.clone(), &bb(1)));
            each(&mut s, &bb(1)); bb(red(&s, &bb(1))); sort(&mut s); sorts(&mut s); bb(&s);
        }
    }
} }
sized!(z1, 1, 3);
sized!(z2, 2, 10);
sized!(z3, 3, 1);
sized!(z4, 4, 6);
sized!(z5, 5, 16);
sized!(z6, 6, 4);
sized!(z8, 8, 12);
sized!(z10, 10, 2);
sized!(z12, 12, 8);
sized!(z14, 14, 18);
sized!(z16, 16, 5);
sized!(z18, 18, 14);

pub fn run(n: usize) {
    if n > 10 { z1::go(n); }
    if n > 11 { z2::go(n); }
    if n > 12 { z3::go(n); }
    if n > 13 { z4::go(n); }
    if n > 14 { z5::go(n); }
    if n > 15 { z6::go(n); }
    if n > 16 { z8::go(n); }
    if n > 17 { z10::go(n); }
    if n > 18 { z12::go(n); }
    if n > 19 { z14::go(n); }
    if n > 20 { z16::go(n); }
    if n > 21 { z18::go(n); }
    if n > 1 { bb(addrs(&vec![[1; 6]; n], &bb(1), &bb(2))); }
    if n > 2 { bb(addrs_fm(&vec![[1; 6]; n], &bb(1))); }
    if n > 3 { bb(drain((0..n).map(|i| Src { t: i as u64, v: vec![Act::U0, Act::U7, Act::One(vec![1; i], vec![]), Act::Two(Box::new(|| ())), Act::Three([1; 6])] }).collect(), &bb(1))); }
    if n > 4 { bb(zipped(&vec![[1; 3]; n], (0..n).map(|_| Some(Act::One(vec![], vec![]))).collect(), &bb(1))); }
    if n > 5 { let _ = bb(all(&vec![[1; 3]; n], &vec![[1; 2]; n], &bb(1))); }
    let a = bb(n as u64);
    if n > 6 { bb(p4a([&a; 4], [&a; 4])); bb(p4b([&a; 4], [&a; 4])); bb(p4c([&a; 4], [&a; 4])); }
}
