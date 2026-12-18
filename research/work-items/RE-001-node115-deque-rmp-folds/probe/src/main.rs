#[derive(Default)]
struct Buffer(Vec<u8>);
impl std::io::Write for Buffer {
    #[inline]
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.write_all(b)?;
        Ok(b.len())
    }
    #[inline]
    fn write_all(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.0
            .try_reserve(b.len())
            .map_err(|_| std::io::ErrorKind::OutOfMemory)?;
        self.0.extend_from_slice(b);
        Ok(())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
use serde::{Serialize, Serializer};
use std::{collections::VecDeque, hint::black_box};
#[derive(Serialize)]
struct PriorityDequeEntry {
    t: Time,
    k: PriorityKey,
}
#[derive(Serialize)]
struct PriorityKey {
    r: u32,
    o: u64,
}
#[derive(Serialize)]
struct Time([u32; 3]);
// Record layout and key order come from the borrowed writer at 0x5af7240.
// The inner codecs are stand-ins. Only the iterator body is being compared.
#[repr(C)]
struct Transfer {
    wei: [u64; 4],
    token: u64,
    send_to_evm_data: Option<SendToEvmData>,
    system_address: Address,
    contract: Address,
    user: Address,
}
impl Serialize for Transfer {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut row = s.serialize_struct("Transfer", 6)?;
        row.serialize_field("token", &self.token)?;
        row.serialize_field("system_address", &self.system_address)?;
        row.serialize_field("contract", &self.contract)?;
        row.serialize_field("wei", &self.wei)?;
        row.serialize_field("user", &self.user)?;
        row.serialize_field("send_to_evm_data", &self.send_to_evm_data)?;
        row.end()
    }
}
type Owned = rmp_serde::Serializer<Vec<u8>>;
type Borrowed<'a> = rmp_serde::Serializer<&'a mut Buffer>;

#[derive(Serialize)]
struct SendToEvmData {
    destination_recipient: [u8; 32],
    destination_chain_id: [u64; 2],
    gas_limit: u64,
    nonce: u64,
    data: Vec<u8>,
}
fn main() {
    black_box(VecDeque::<PriorityDequeEntry>::serialize::<&mut Owned> as *const ());
    black_box(VecDeque::<PriorityDequeEntry>::serialize::<&mut Borrowed> as *const ());
    black_box(VecDeque::<Transfer>::serialize::<&mut Borrowed> as *const ());
    black_box(VecDeque::<u64>::serialize::<&mut Owned> as *const ());
    black_box(VecDeque::<u64>::serialize::<&mut Borrowed> as *const ());
}
struct Address([u8; 20]);
impl Serialize for Address {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
    }
}

#[test]
fn layouts_and_wrap() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<PriorityDequeEntry>(), 32);
    assert_eq!(offset_of!(PriorityDequeEntry, t), 16);
    assert_eq!(size_of::<Transfer>(), 192);
    assert_eq!(
        [
            offset_of!(Transfer, wei),
            offset_of!(Transfer, token),
            offset_of!(Transfer, send_to_evm_data),
            offset_of!(Transfer, system_address),
            offset_of!(Transfer, contract),
            offset_of!(Transfer, user)
        ],
        [0, 32, 40, 128, 148, 168]
    );
    let mut ring = VecDeque::with_capacity(4);
    ring.extend([1u64, 2, 3, 4]);
    assert_eq!(ring.pop_front(), Some(1));
    ring.push_back(256);
    assert_eq!(ring.as_slices(), (&[2, 3, 4][..], &[256][..]));
    let mut b = Buffer::default();
    ring.serialize(&mut Borrowed::new(&mut b)).unwrap();
    assert_eq!(b.0, [0x94, 2, 3, 4, 0xcd, 1, 0]);
    assert_eq!(rmp_serde::to_vec(&ring).unwrap(), b.0);
    ring.clear();
    assert_eq!(rmp_serde::to_vec(&ring).unwrap(), [0x90]);
}
