
#[inline(never)]
fn order_id<S: serde::ser::SerializeStruct>(s: &mut S, id: Oid) -> Result<(), S::Error> {
    s.serialize_field("o", &id)
}

impl<M: Market> Serialize for BookOrder<M> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut len = 4;
        macro_rules! count {
            ($($field:ident),+) => { $( len += usize::from(!is_default(&self.$field)); )+ };
        }
        count!(prev_key, next_key, is_position_tpsl, resting_sz, orig_sz, priority_rate);
        let mut s = serializer.serialize_struct("BookOrder", len)?;
        macro_rules! optional {
            ($key:literal, $field:ident) => {
                if !is_default(&self.$field) {
                    s.serialize_field($key, &self.$field)?;
                } else {
                    s.skip_field($key)?;
                }
            };
        }
        optional!("p", prev_key);
        optional!("n", next_key);
        optional!("i", is_position_tpsl);
        optional!("r", resting_sz);
        optional!("O", orig_sz);
        optional!("P", priority_rate);
        s.serialize_field("u", &self.user)?;
        s.serialize_field("t", &self.tif)?;
        s.serialize_field("c", &self.core)?;
        order_id(&mut s, self.oid)?;
        s.end()
    }
}
