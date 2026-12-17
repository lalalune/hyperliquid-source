#![no_std]
#[path = "../../../../src/node115-slice20-equal/optional_tail.rs"]
mod model;

#[unsafe(no_mangle)]
pub fn tag55(a: &model::Payload<'_>, b: &model::Payload<'_>) -> bool {
    model::tag55(a, b)
}
