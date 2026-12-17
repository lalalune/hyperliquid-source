// Independent reconstruction and concrete Any dispatch witnesses.
use std::any::Any;

#[unsafe(no_mangle)]
pub fn classify(value: &dyn Any) -> &str {
    if let Some(text) = value.downcast_ref::<&str>() {
        text
    } else if let Some(owned) = value.downcast_ref::<String>() {
        owned.as_str()
    } else {
        "Box<dyn Any>"
    }
}

#[unsafe(no_mangle)]
pub static BORROWED: &(dyn Any + Sync) = &"";

#[unsafe(no_mangle)]
pub static OWNED: &(dyn Any + Sync) = &String::new();
