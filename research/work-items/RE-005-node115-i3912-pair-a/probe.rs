use serde_json::ser::{PrettyFormatter, Serializer as Json};
type Writer<'a> = Json<&'a mut Vec<u8>, PrettyFormatter<'a>>;

pub struct Text(pub String);
macro_rules! arm {
    ($name:ident,$key:literal) => {
        #[no_mangle]
        pub fn $name(w: &mut Writer<'_>, v: &Text) -> serde_json::Result<()> {
            serde_json::ser::write_text(w, $key, &v.0)
        }
    };
}
arm!(px, "px");
arm!(f, "f");
arm!(zz, "ZZ");

fn main() {
    use std::hint::black_box;
    black_box(px as *const ());
    black_box(f as *const ());
    black_box(zz as *const ());
    black_box(Vec::<u64>::reserve as *const ());
    black_box(Vec::<u16>::reserve as *const ());
}
