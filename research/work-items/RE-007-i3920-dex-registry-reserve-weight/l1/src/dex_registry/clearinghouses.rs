//! Registry lookup projection at the observed panic location.
use support::House;

// Separate type for the registry's copy of the error drop glue.
#[derive(Debug)]
#[repr(u16)]
#[allow(dead_code)]
enum Failure {
    Layout([u128; 6]) = 0,
    Message(String) = 0x3d,
    Nested(Vec<String>) = 0x40,
    Opaque(Box<dyn std::any::Any>) = 0xf0,
    UnknownCh = 0x156,
}
pub fn first(houses: &mut [House]) -> &mut House {
    let v = houses.get_mut(0);
    v.ok_or(Failure::UnknownCh).unwrap()
}
