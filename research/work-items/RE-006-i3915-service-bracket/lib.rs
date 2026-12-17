//! Structural witness for a cloneable service trait object. Method tags
//! distinguish slots in the object file. They are test data only.
#![forbid(unsafe_code)]
use std::sync::Arc;
pub trait Service {
    fn ready(&mut self) -> u8;
    fn call(&mut self) -> u16;
    fn duplicate(&self) -> Box<dyn Service>;
}
#[derive(Clone, Default)]
struct Empty<const STATUS: u16>;
#[derive(Clone, Default)]
struct State([Arc<u64>; 4]);
#[derive(Clone, Default)]
struct Flagged([Arc<u64>; 4], u8);

macro_rules! service {
    ($name:ident, $ty:ty, $this:ident, $value:expr) => {
        impl Service for $ty {
            fn ready(&mut self) -> u8 { 0 }
            fn call(&mut $this) -> u16 { $value }
            #[inline(never)]
            fn duplicate(&self) -> Box<dyn Service> { Box::new(self.clone()) }
        }
        pub fn $name() -> Box<dyn Service> {
            Box::new(<$ty>::default())
        }
    };
}
service!(empty_a, Empty<405>, self, 405);
service!(empty_b, Empty<404>, self, 404);
service!(state, State, self, *self.0[0] as u16);
service!(flagged, Flagged, self, u16::from(self.1) ^ *self.0[0] as u16);

#[test]
fn callbacks_preserve_value_and_layout() {
    for (mut object, size, align) in [
        (empty_a(), 0, 1),
        (empty_b(), 0, 1),
        (state(), 32, 8),
        (flagged(), 40, 8),
    ] {
        let mut copy = object.duplicate();
        assert_eq!(std::mem::size_of_val(&*copy), size);
        assert_eq!(std::mem::align_of_val(&*copy), align);
        assert_eq!(copy.ready(), 0);
        assert_eq!(copy.call(), object.call());
    }
}
