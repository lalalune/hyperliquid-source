// MIT. Host-only behavioral checks for the recovered two-pass wrapper.
use bincode_fork::*;
use std::cell::RefCell;
#[derive(Clone)]
struct Item<'a> { id: u8, events: &'a RefCell<Vec<u8>>, fail_at: usize }
impl Encode for Item<'_> {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        let mut events = self.events.borrow_mut();
        events.push(self.id);
        if events.len() == self.fail_at { return Err(EncodeError::Other("sentinel")); }
        e.write_u8(self.id)
    }
}
fn prefix(n: usize) -> Vec<u8> {
    match n {
        0..=250 => vec![n as u8],
        251..=65535 => { let mut b=vec![251]; b.extend((n as u16).to_le_bytes()); b },
        _ => { let mut b=vec![252]; b.extend((n as u32).to_le_bytes()); b },
    }
}
fn main() {
    let events=RefCell::new(Vec::new());
    for n in [0,1,2,249,250,251,252,65535,65536] {
        events.borrow_mut().clear();
        let items: Vec<_>=(0..n).map(|i| Item { id:(i%256) as u8, events:&events, fail_at:usize::MAX }).collect();
        let bytes=encode_to_vec(&items, standard()).unwrap();
        let mut expected=prefix(n);
        expected.extend((0..n).map(|i|(i%256) as u8));
        assert_eq!(bytes,expected,"wire at count {n}");
        assert_eq!(bytes.capacity(),expected.len(),"preallocation at count {n}");
        let pass:Vec<_>=(0..n).map(|i|(i%256) as u8).collect();
        assert_eq!(*events.borrow(),[pass.clone(),pass].concat(),"two ordered passes");
    }
    for fail_at in 1..=6 {
        events.borrow_mut().clear();
        let items:Vec<_>=(0..3).map(|i|Item {id:i,events:&events,fail_at}).collect();
        assert!(matches!(encode_to_vec(&items,standard()),Err(EncodeError::Other("sentinel"))));
        assert_eq!(*events.borrow(), (0..fail_at).map(|i|(i%3) as u8).collect::<Vec<_>>());
    }
    println!("PASS 9 length boundaries, exact preallocation, ordered passes, 6 pass/error exits");
}
