pub struct KeyDecay {
    m: DecayMode,
    n: u64,
    r: f64,
    k: bool,
    c: bool,
}

impl Serialize for KeyDecay {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("KeyDecay", 3 + flag_count(&self.k) + flag_count(&self.c))?;
        st.serialize_field("m", &self.m)?;
        st.serialize_field("n", &self.n)?;
        st.serialize_field("r", &self.r)?;
        if !is_default(&self.k) {
            st.serialize_field("k", &self.k)?;
        }
        if !is_default(&self.c) {
            st.serialize_field("c", &self.c)?;
        }
        st.end()
    }
}

#[inline(never)]
fn flag_count(value: &bool) -> usize {
    *value as usize
}
