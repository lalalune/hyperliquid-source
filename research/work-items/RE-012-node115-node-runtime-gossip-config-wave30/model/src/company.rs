use std::hint::black_box;

pub mod c0 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S0 { pub f0_0: u64, pub f0_1: bool, pub f0_2: [u16; 3], pub f0_3: u64 }
    #[inline(never)]
    pub fn save(x: &S0) -> bool { st::savep(x, black_box("c0.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S0::default()))); }
}
pub mod c1 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S1 { pub f1_0: Option<u16>, pub f1_1: f64, pub f1_2: Vec<(u64, String)>, pub f1_3: Option<u16>, pub f1_4: f64 }
    #[inline(never)]
    pub fn save(x: &S1) -> bool { st::savep(x, black_box("c1.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S1::default()))); }
}
pub mod c2 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S2 { pub f2_0: Vec<String>, pub f2_1: u32, pub f2_2: String, pub f2_3: Vec<String>, pub f2_4: u32, pub f2_5: String }
    #[inline(never)]
    pub fn save(x: &S2) -> bool { st::savep(x, black_box("c2.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S2::default()))); }
}
pub mod c3 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S3 { pub f3_0: Option<String>, pub f3_1: Option<Vec<i32>>, pub f3_2: i64, pub f3_3: Option<String> }
    #[inline(never)]
    pub fn save(x: &S3) -> bool { st::savep(x, black_box("c3.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S3::default()))); }
}
pub mod c4 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S4 { pub f4_0: char, pub f4_1: Vec<u32>, pub f4_2: (u8, u8), pub f4_3: char, pub f4_4: Vec<u32> }
    #[inline(never)]
    pub fn save(x: &S4) -> bool { st::savep(x, black_box("c4.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S4::default()))); }
}
pub mod c5 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S5 { pub f5_0: u64, pub f5_1: bool, pub f5_2: [u16; 3], pub f5_3: u64, pub f5_4: bool, pub f5_5: [u16; 3] }
    #[inline(never)]
    pub fn save(x: &S5) -> bool { st::savep(x, black_box("c5.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S5::default()))); }
}
pub mod c6 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S6 { pub f6_0: Option<u16>, pub f6_1: f64, pub f6_2: Vec<(u64, String)>, pub f6_3: Option<u16> }
    #[inline(never)]
    pub fn save(x: &S6) -> bool { st::savep(x, black_box("c6.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S6::default()))); }
}
pub mod c7 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S7 { pub f7_0: Vec<String>, pub f7_1: u32, pub f7_2: String, pub f7_3: Vec<String>, pub f7_4: u32 }
    #[inline(never)]
    pub fn save(x: &S7) -> bool { st::savep(x, black_box("c7.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S7::default()))); }
}
pub mod c8 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S8 { pub f8_0: Option<String>, pub f8_1: Option<Vec<i32>>, pub f8_2: i64, pub f8_3: Option<String>, pub f8_4: Option<Vec<i32>>, pub f8_5: i64 }
    #[inline(never)]
    pub fn save(x: &S8) -> bool { st::savep(x, black_box("c8.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S8::default()))); }
}
pub mod c9 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S9 { pub f9_0: char, pub f9_1: Vec<u32>, pub f9_2: (u8, u8), pub f9_3: char }
    #[inline(never)]
    pub fn save(x: &S9) -> bool { st::savep(x, black_box("c9.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S9::default()))); }
}
pub mod c10 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S10 { pub f10_0: u64, pub f10_1: bool, pub f10_2: [u16; 3], pub f10_3: u64, pub f10_4: bool }
    #[inline(never)]
    pub fn save(x: &S10) -> bool { st::savep(x, black_box("c10.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S10::default()))); }
}
pub mod c11 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S11 { pub f11_0: Option<u16>, pub f11_1: f64, pub f11_2: Vec<(u64, String)>, pub f11_3: Option<u16>, pub f11_4: f64, pub f11_5: Vec<(u64, String)> }
    #[inline(never)]
    pub fn save(x: &S11) -> bool { st::savep(x, black_box("c11.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S11::default()))); }
}
pub mod c12 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S12 { pub f12_0: Vec<String>, pub f12_1: u32, pub f12_2: String, pub f12_3: Vec<String> }
    #[inline(never)]
    pub fn save(x: &S12) -> bool { st::savep(x, black_box("c12.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S12::default()))); }
}
pub mod c13 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S13 { pub f13_0: Option<String>, pub f13_1: Option<Vec<i32>>, pub f13_2: i64, pub f13_3: Option<String>, pub f13_4: Option<Vec<i32>> }
    #[inline(never)]
    pub fn save(x: &S13) -> bool { st::savep(x, black_box("c13.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S13::default()))); }
}
pub mod c14 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S14 { pub f14_0: char, pub f14_1: Vec<u32>, pub f14_2: (u8, u8), pub f14_3: char, pub f14_4: Vec<u32>, pub f14_5: (u8, u8) }
    #[inline(never)]
    pub fn save(x: &S14) -> bool { st::savep(x, black_box("c14.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S14::default()))); }
}
pub mod c15 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S15 { pub f15_0: u64, pub f15_1: bool, pub f15_2: [u16; 3], pub f15_3: u64 }
    #[inline(never)]
    pub fn save(x: &S15) -> bool { st::savep(x, black_box("c15.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S15::default()))); }
}
pub mod c16 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S16 { pub f16_0: Option<u16>, pub f16_1: f64, pub f16_2: Vec<(u64, String)>, pub f16_3: Option<u16>, pub f16_4: f64 }
    #[inline(never)]
    pub fn save(x: &S16) -> bool { st::savep(x, black_box("c16.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S16::default()))); }
}
pub mod c17 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S17 { pub f17_0: Vec<String>, pub f17_1: u32, pub f17_2: String, pub f17_3: Vec<String>, pub f17_4: u32, pub f17_5: String }
    #[inline(never)]
    pub fn save(x: &S17) -> bool { st::savep(x, black_box("c17.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S17::default()))); }
}
pub mod c18 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S18 { pub f18_0: Option<String>, pub f18_1: Option<Vec<i32>>, pub f18_2: i64, pub f18_3: Option<String> }
    #[inline(never)]
    pub fn save(x: &S18) -> bool { st::savep(x, black_box("c18.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S18::default()))); }
}
pub mod c19 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S19 { pub f19_0: char, pub f19_1: Vec<u32>, pub f19_2: (u8, u8), pub f19_3: char, pub f19_4: Vec<u32> }
    #[inline(never)]
    pub fn save(x: &S19) -> bool { st::savep(x, black_box("c19.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S19::default()))); }
}
pub mod c20 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S20 { pub f20_0: u64, pub f20_1: bool, pub f20_2: [u16; 3], pub f20_3: u64, pub f20_4: bool, pub f20_5: [u16; 3] }
    #[inline(never)]
    pub fn save(x: &S20) -> bool { st::savep(x, black_box("c20.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S20::default()))); }
}
pub mod c21 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S21 { pub f21_0: Option<u16>, pub f21_1: f64, pub f21_2: Vec<(u64, String)>, pub f21_3: Option<u16> }
    #[inline(never)]
    pub fn save(x: &S21) -> bool { st::savep(x, black_box("c21.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S21::default()))); }
}
pub mod c22 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S22 { pub f22_0: Vec<String>, pub f22_1: u32, pub f22_2: String, pub f22_3: Vec<String>, pub f22_4: u32 }
    #[inline(never)]
    pub fn save(x: &S22) -> bool { st::savep(x, black_box("c22.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S22::default()))); }
}
pub mod c23 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S23 { pub f23_0: Option<String>, pub f23_1: Option<Vec<i32>>, pub f23_2: i64, pub f23_3: Option<String>, pub f23_4: Option<Vec<i32>>, pub f23_5: i64 }
    #[inline(never)]
    pub fn save(x: &S23) -> bool { st::savep(x, black_box("c23.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S23::default()))); }
}
pub mod c24 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S24 { pub f24_0: char, pub f24_1: Vec<u32>, pub f24_2: (u8, u8), pub f24_3: char }
    #[inline(never)]
    pub fn save(x: &S24) -> bool { st::savep(x, black_box("c24.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S24::default()))); }
}
pub mod c25 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S25 { pub f25_0: u64, pub f25_1: bool, pub f25_2: [u16; 3], pub f25_3: u64, pub f25_4: bool }
    #[inline(never)]
    pub fn save(x: &S25) -> bool { st::savep(x, black_box("c25.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S25::default()))); }
}
pub mod c26 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S26 { pub f26_0: Option<u16>, pub f26_1: f64, pub f26_2: Vec<(u64, String)>, pub f26_3: Option<u16>, pub f26_4: f64, pub f26_5: Vec<(u64, String)> }
    #[inline(never)]
    pub fn save(x: &S26) -> bool { st::savep(x, black_box("c26.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S26::default()))); }
}
pub mod c27 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S27 { pub f27_0: Vec<String>, pub f27_1: u32, pub f27_2: String, pub f27_3: Vec<String> }
    #[inline(never)]
    pub fn save(x: &S27) -> bool { st::savep(x, black_box("c27.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S27::default()))); }
}
pub mod c28 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S28 { pub f28_0: Option<String>, pub f28_1: Option<Vec<i32>>, pub f28_2: i64, pub f28_3: Option<String>, pub f28_4: Option<Vec<i32>> }
    #[inline(never)]
    pub fn save(x: &S28) -> bool { st::savep(x, black_box("c28.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S28::default()))); }
}
pub mod c29 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S29 { pub f29_0: char, pub f29_1: Vec<u32>, pub f29_2: (u8, u8), pub f29_3: char, pub f29_4: Vec<u32>, pub f29_5: (u8, u8) }
    #[inline(never)]
    pub fn save(x: &S29) -> bool { st::savep(x, black_box("c29.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S29::default()))); }
}
pub mod c30 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S30 { pub f30_0: u64, pub f30_1: bool, pub f30_2: [u16; 3], pub f30_3: u64 }
    #[inline(never)]
    pub fn save(x: &S30) -> bool { st::savep(x, black_box("c30.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S30::default()))); }
}
pub mod c31 {
    use std::hint::black_box;
    #[derive(serde::Serialize, Default)]
    pub struct S31 { pub f31_0: Option<u16>, pub f31_1: f64, pub f31_2: Vec<(u64, String)>, pub f31_3: Option<u16>, pub f31_4: f64 }
    #[inline(never)]
    pub fn save(x: &S31) -> bool { st::savep(x, black_box("c31.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(S31::default()))); }
}

pub mod disp {
    use std::hint::black_box;
    pub struct Shown(pub u64);
    impl serde::Serialize for Shown {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_str(&format_args!("{:x}", self.0))
        }
    }
    #[derive(serde::Serialize)]
    pub struct D { pub a: Shown, pub b: Shown }
    #[inline(never)]
    pub fn save(x: &D) -> bool { st::savep(x, black_box("d.json")).is_ok() }
    pub fn run() { black_box(save(&black_box(D { a: Shown(1), b: Shown(2) }))); }
}

pub mod wide {
    use std::hint::black_box;
    #[inline(never)]
    pub fn grow(n: usize) -> Vec<u64> {
        let mut v: Vec<u64> = Vec::new();
        v.reserve(n);
        v.push(n as u64);
        v
    }
    #[inline(never)]
    pub fn grow32(n: usize) -> Vec<[u32; 3]> {
        let mut v: Vec<[u32; 3]> = Vec::new();
        v.reserve(n);
        v.push([n as u32; 3]);
        v
    }
    pub fn run() { black_box(grow(black_box(9))); black_box(grow32(black_box(9))); }
}
pub fn run() {
    wide::run();
    disp::run();
    c0::run();
    c1::run();
    c2::run();
    c3::run();
    c4::run();
    c5::run();
    c6::run();
    c7::run();
    c8::run();
    c9::run();
    c10::run();
    c11::run();
    c12::run();
    c13::run();
    c14::run();
    c15::run();
    c16::run();
    c17::run();
    c18::run();
    c19::run();
    c20::run();
    c21::run();
    c22::run();
    c23::run();
    c24::run();
    c25::run();
    c26::run();
    c27::run();
    c28::run();
    c29::run();
    c30::run();
    c31::run();
}
