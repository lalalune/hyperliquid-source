#![allow(non_camel_case_types)]
pub enum Key {
    ln,
    R,
    C,
    P,
    t,
    no,
    f,
    r,
    a,
    s,
    Other,
}
#[no_mangle]
pub fn user_key(name: &str) -> Result<Key, Box<std::io::Error>> {
    match name {
        "ln" => Ok(Key::ln),
        "R" => Ok(Key::R),
        "C" => Ok(Key::C),
        "P" => Ok(Key::P),
        "t" => Ok(Key::t),
        "no" => Ok(Key::no),
        "f" => Ok(Key::f),
        "r" => Ok(Key::r),
        "a" => Ok(Key::a),
        "s" => Ok(Key::s),
        _ => Ok(Key::Other),
    }
}

fn main() {
    std::hint::black_box(user_key as *const ());
}
