#[allow(dead_code)]
mod token;
use std::ptr::drop_in_place;
use token::Annotation;

const _: () = assert!(size_of::<Option<Annotation>>() == 112);

#[unsafe(no_mangle)]
pub fn optional() -> unsafe fn(*mut Option<Annotation>) {
    drop_in_place
}

#[unsafe(no_mangle)]
pub fn inner() -> unsafe fn(*mut Annotation) {
    drop_in_place
}
