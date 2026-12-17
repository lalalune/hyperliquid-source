//! Clean-room zero-dependency rustc 1.95.0 reconstruction for 4 node #115 storage FDEs (+2,305 B):
//! - 0x24a9b70 (952 B): core::ptr::drop_in_place<Swap208> (snapshot selector 208-byte stride trio/pair)
//! - 0x24aa210 (952 B): core::ptr::drop_in_place<Swap200> (snapshot selector 200-byte stride trio/pair)
//! - 0x230af10 (297 B): core::ptr::drop_in_place<Node168> (recursive 168-byte snapshot tree node)
//! - 0x4e342b0 (104 B): missing_field_err (rmp_serde missing-field error wrapper)

#[cfg(not(test))]
extern crate jem_shim;

#[cfg(not(test))]
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

use std::any::Any;
use std::fmt;
use std::hint::black_box;

pub struct Node168 {
    pub a: Vec<u8>,
    pub b: Vec<u8>,
    pub children: Vec<Node168>,
    pub c: Vec<u8>,
    pub pad: [u64; 9],
}

#[repr(u64)]
pub enum Elem208 {
    A([u64; 3], Node168),
    B(Node168, [u64; 4]),
}

#[repr(u64)]
pub enum Elem200 {
    A([u64; 3], Node168),
    B(Node168, [u64; 3]),
}

pub enum Swap208 {
    Two([Vec<Elem208>; 2]),
    Three([Vec<Elem208>; 2], Vec<Elem208>),
}

pub enum Swap200 {
    Two([Vec<Elem200>; 2]),
    Three([Vec<Elem200>; 2], Vec<Elem200>),
}

#[repr(u8)]
pub enum Err32 {
    E0(String),
    E1(u64),
    E2(u64),
    E3(u64),
    E4(u64),
    E5(u64),
    E6(u64),
    E7(u64),
    E8(u64),
}

#[inline(never)]
pub fn drop_swap208(x: Swap208) {
    drop(x);
}

#[inline(never)]
pub fn drop_swap200(x: Swap200) {
    drop(x);
}

#[inline(never)]
pub fn make_fmt_err(args: fmt::Arguments<'_>) -> Result<(), Err32> {
    let _ = black_box(args);
    if black_box(true) {
        Err(Err32::E0(String::new()))
    } else {
        Ok(())
    }
}

#[inline(never)]
pub fn missing_field_err(field: &'static str) -> Result<(), Err32> {
    make_fmt_err(format_args!("missing field `{}`", field))?;
    Ok(())
}

#[cfg(not(test))]
fn main() {
    let f208: fn(Swap208) = black_box(drop_swap208);
    f208(black_box(Swap208::Three([Vec::new(), Vec::new()], Vec::new())));
    let f200: fn(Swap200) = black_box(drop_swap200);
    f200(black_box(Swap200::Three([Vec::new(), Vec::new()], Vec::new())));
    let fm: fn(fmt::Arguments<'_>) -> Result<(), Err32> = black_box(make_fmt_err);
    let fe: fn(&'static str) -> Result<(), Err32> = black_box(missing_field_err);
    let _ = black_box(fm(format_args!("x")));
    let _ = black_box(fe(black_box("field")));

    let n = Node168 {
        a: vec![1],
        b: vec![2],
        children: vec![],
        c: vec![3],
        pad: [0; 9],
    };
    let objs: Vec<Box<dyn Any>> = vec![
        Box::new(n),
        Box::new(Swap208::Two([Vec::new(), Vec::new()])),
        Box::new(Swap200::Two([Vec::new(), Vec::new()])),
    ];
    black_box(objs);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts_and_drops_behave_expectedly() {
        assert_eq!(std::mem::size_of::<Node168>(), 168);
        assert_eq!(std::mem::size_of::<Elem208>(), 208);
        assert_eq!(std::mem::size_of::<Elem200>(), 200);

        let child = Node168 { a: vec![1], b: vec![2], children: vec![], c: vec![3], pad: [0; 9] };
        let parent = Node168 { a: vec![4], b: vec![5], children: vec![child], c: vec![6], pad: [1; 9] };
        drop_swap208(Swap208::Three([vec![Elem208::A([1, 2, 3], parent)], vec![]], vec![]));
        drop_swap200(Swap200::Two([vec![], vec![]]));
        assert!(missing_field_err("test_field").is_err());
    }
}
