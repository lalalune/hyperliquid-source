#![no_std]
#[path = "../../../../src/node115-slice20-equal/paired_bytes.rs"]
mod model;

#[unsafe(no_mangle)]
pub fn tag54(a: &model::Payload<'_>, b: &model::Payload<'_>) -> Option<bool> {
    model::compare(54, a, b)
}

#[unsafe(no_mangle)]
pub fn tag62(a: &model::Payload<'_>, b: &model::Payload<'_>) -> Option<bool> {
    model::compare(62, a, b)
}
