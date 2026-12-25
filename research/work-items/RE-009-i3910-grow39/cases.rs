#![forbid(unsafe_code)]
mod marker;

fn main() {
    for byte in u8::MIN..=u8::MAX {
        let tag = marker::Marker::from_u8(byte);
        assert_eq!(byte, tag.to_u8());
        let pretty = format!("{tag:#?}").replace('\n', "\\n");
        println!("{byte}\t{tag:?}\t{pretty}");
    }
}
