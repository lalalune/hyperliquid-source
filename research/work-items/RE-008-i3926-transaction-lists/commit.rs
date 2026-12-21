impl Serialize for Commit<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut slot = None;
        s.start_sequence(&mut slot, &self.0 .0)?;
        // The only implementation installs the writer before returning
        // success. No subsequent call takes ownership of the slot.
        let seq = slot.as_mut().unwrap();
        seq.serialize_element(&self.0 .1)?;
        block_list(seq, self.0 .2.as_slice())?;
        seq.serialize_element(&self.0 .3)?;
        seq.serialize_element(&self.0 .4)?;
        slot.unwrap().end()
    }
}
