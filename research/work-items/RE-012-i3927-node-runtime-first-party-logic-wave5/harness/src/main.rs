#![forbid(unsafe_code)]
use dep::{push_big192, Overflow};
use std::fmt;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// 1. 0x56568c0 (249 B): Duration deserialize_missing_field_or_f64
#[repr(u8)]
pub enum RmpErr {
    V0([u64; 3]),
    V1([u64; 3]),
    V2([u64; 3]),
    V3([u64; 3]),
    V4([u64; 3]),
    V5([u64; 3]),
    V6([u64; 3]),
    V7([u64; 3]),
    V8([u64; 3]),
}

#[inline(never)]
pub fn err_from_args(args: fmt::Arguments<'_>) -> Result<f64, RmpErr> {
    black_box(args);
    black_box(Ok(0.0))
}

#[inline(never)]
pub fn err_custom(msg: &str) -> RmpErr {
    black_box(msg);
    black_box(RmpErr::V0([0; 3]))
}

#[inline(never)]
pub fn deser_duration_field(field: &str) -> Result<f64, RmpErr> {
    let v = err_from_args(format_args!("missing field `{field}`"))?;
    if v.is_finite() && v >= 0.0 {
        Ok(v)
    } else {
        Err(err_custom("invalid Duration"))
    }
}

// 2. 0x5a4fc10 / 0x2c9cbb0 (64 B): (Vec<[u64; 9]>, Vec<[u64; 9]>)
pub struct TwoVec72(pub Vec<[u64; 9]>, pub Vec<[u64; 9]>);

// 3. 0x5a4be80 / 0x2c977f0 / 0x2ab1ac0 (140 B): Option<Vec<(Box<[u8]>, Box<[u8]>)>>
pub struct OptVecPairSlice(pub Option<Vec<(Box<[u8]>, Box<[u8]>)>>);

// 4. 0x5a4f080 (92 B): Vec<Elem400>
pub struct Elem400 {
    pub s: [String; 16],
    pub pad: [u64; 2],
}
pub struct WrapVec400(pub Vec<Elem400>);

// 5. 0x5a505e0 (100 B): (Option<EnumDrop152>, String)
pub struct UnwDrop(pub [u64; 3]);
impl Drop for UnwDrop {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
#[repr(u32)]
pub enum EnumDrop152 {
    A([String; 5], UnwDrop),
    B([String; 5], UnwDrop),
}
#[repr(C)]
pub struct PairEnumStr {
    pub e: Option<EnumDrop152>,
    pub s: String,
}

// 6. 0x5a4bb50 (47 B): TriEnum
pub struct DropSmall(pub [u64; 3]);
impl Drop for DropSmall {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}
#[repr(u32)]
pub enum TriEnum {
    Str(Option<String>),
    Inner(DropSmall),
    Empty,
}

#[inline(never)]
pub fn keep_two_vec72(x: TwoVec72) -> Box<dyn std::any::Any> {
    Box::new(x)
}
#[inline(never)]
pub fn keep_opt_vec_pair(x: OptVecPairSlice) -> Box<dyn std::any::Any> {
    Box::new(x)
}
#[inline(never)]
pub fn keep_vec400(x: WrapVec400) -> Box<dyn std::any::Any> {
    Box::new(x)
}
#[inline(never)]
pub fn keep_box_slice400(x: Box<[Elem400]>) -> Box<dyn std::any::Any> {
    Box::new(x)
}
#[inline(never)]
pub fn keep_vec400_b(x: Vec<Elem400>) -> Box<dyn std::any::Any> {
    Box::new(x)
}
#[inline(never)]
pub fn keep_pair_enum_str(x: PairEnumStr) -> Box<dyn std::any::Any> {
    Box::new(x)
}
#[inline(never)]
pub fn keep_box_enum152(x: EnumDrop152) -> Box<dyn std::any::Any> {
    Box::new(x)
}
#[inline(never)]
pub fn keep_enum152_b(x: Option<EnumDrop152>) -> Box<dyn std::any::Any> {
    Box::new(x)
}
#[inline(never)]
pub fn keep_tri_enum(x: TriEnum) -> Box<dyn std::any::Any> {
    Box::new(x)
}

fn main() {
    black_box(deser_duration_field as *const () as usize);
    black_box(err_from_args as *const () as usize);
    black_box(err_custom as *const () as usize);
    black_box(push_big192 as *const () as usize);
    black_box(<Overflow as fmt::Debug>::fmt as *const () as usize);
    black_box(keep_two_vec72 as *const () as usize);
    black_box(keep_opt_vec_pair as *const () as usize);
    black_box(keep_vec400 as *const () as usize);
    black_box(keep_box_slice400 as *const () as usize);
    black_box(keep_vec400_b as *const () as usize);
    black_box(keep_pair_enum_str as *const () as usize);
    black_box(keep_box_enum152 as *const () as usize);
    black_box(keep_enum152_b as *const () as usize);
    black_box(keep_tri_enum as *const () as usize);
}

#[cfg(test)]
mod tests {
    use super::*;
    use dep::{Big192, F0, F1, F2};

    #[test]
    fn duration_and_overflow_formatting_behave_as_expected() {
        assert_eq!(deser_duration_field("timeout").ok(), Some(0.0));
        let ovf = Overflow(F0(1), F1(2), F2(3));
        assert_eq!(format!("{ovf:?}"), "Overflow(F0(1), F1(2), F2(3))");
    }

    #[test]
    fn vec_push_big192_and_drop_paths_work() {
        let mut v = Vec::new();
        push_big192(
            &mut v,
            Big192 {
                head: [0; 5],
                vt: None,
                a: 1,
                b: 2,
                payload: [3; 16],
            },
        );
        assert_eq!(v.len(), 1);
    }

    #[test]
    fn compound_drop_wrappers_release_cleanly() {
        drop(keep_two_vec72(TwoVec72(vec![[1; 9]], vec![[2; 9]])));
        drop(keep_opt_vec_pair(OptVecPairSlice(Some(vec![(
            vec![1u8, 2].into_boxed_slice(),
            vec![3u8].into_boxed_slice(),
        )]))));
        drop(keep_pair_enum_str(PairEnumStr {
            e: None,
            s: String::from("ok"),
        }));
        drop(keep_tri_enum(TriEnum::Str(Some(String::from("x")))));
        drop(keep_tri_enum(TriEnum::Inner(DropSmall([1, 2, 3]))));
        drop(keep_tri_enum(TriEnum::Empty));
    }
}
