use alloy_rlp::{list_length, BufMut, Encodable, Header};

struct Width(usize);
impl Encodable for Width {
    fn length(&self) -> usize { self.0 }
    fn encode(&self, _: &mut dyn BufMut) { unreachable!() }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for arg in std::env::args().skip(1) {
        let n = arg.parse::<usize>().unwrap();
        let header = Header { list: true, payload_length: n };
        let mut bytes = vec![4u8];
        header.encode(&mut bytes);
        let total = std::panic::catch_unwind(|| header.length_with_payload()).ok();
        let list = std::panic::catch_unwind(|| list_length::<Width, Width>(&[Width(n)])).ok();
        assert_eq!(list, total);
        print!("{n} {} ", total.map_or("overflow".into(), |v| v.to_string()));
        for b in bytes { print!("{b:02x}"); }
        println!();
    }
    assert!(std::panic::catch_unwind(|| {
        list_length::<Width, Width>(&[Width(usize::MAX), Width(1)])
    }).is_err());
}
