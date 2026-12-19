//! EVM database stand-in: 0x1b20 bytes, a Clone that reopens the database (0x3915d30), and a Drop.
pub struct EvmDb {
    pub home: Vec<u8>,
    pub height: u64,
    pub unread: [u64; 864],
}
const _: () = assert!(size_of::<EvmDb>() == 0x1b20);

impl Clone for EvmDb {
    fn clone(&self) -> Self {
        let mut home = self.home.clone();
        home.extend_from_slice(b"/reopen");
        let mut db = EvmDb { home, height: self.height, unread: [0; 864] };
        for (i, w) in db.unread.iter_mut().enumerate() {
            *w = self.unread[i].wrapping_mul(i as u64 + 1);
        }
        db
    }
}
impl Drop for EvmDb {
    fn drop(&mut self) {
        if self.height == u64::MAX {
            eprintln!("drop {}", self.home.len());
        }
    }
}
