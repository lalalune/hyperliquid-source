// RE-008, node #115, 0x51ffde0. Even a tree with no root has a length prefix.
// The entry value is the round followed by the three signature fields.
impl Encode for BTreeMap<[u8; 20], (u64, Signature)> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let len = self.len();
        e.writer().write_u64(len as u64)?;
        let entries = self.iter();
        if entries.len() > 0 {
            for (key, value) in entries {
                e.enc_addr20(key)?;
                value.encode(e)?;
            }
        }
        Ok(())
    }
}
