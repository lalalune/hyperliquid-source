#![forbid(unsafe_code)]

fn main() {
    let host = std::env::args().nth(1).unwrap();
    println!("{:?}", idna::domain_to_ascii_cow(host.as_bytes(), idna::AsciiDenyList::URL));
}
