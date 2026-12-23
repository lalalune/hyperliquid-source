use serde::__private229::ser::content::Content;
#[inline(never)]
pub fn append(values: &mut Vec<Content>, item: Content) {
    values.push(item);
}
#[inline(never)]
pub fn append_field(values: &mut Vec<(&'static str, Content)>, item: (&'static str, Content)) {
    values.push(item);
}
