extern crate mime;

pub fn names(m: &mime::Mime) -> (mime::Name<'_>, mime::Name<'_>, Option<mime::Name<'_>>) {
    (m.type_(), m.subtype(), m.suffix())
}
