impl<M: Market> BookOrder<M> {
    pub fn pretty(
        &self,
        serializer: &mut serde_json::Serializer<
            &mut Vec<u8>,
            serde_json::ser::PrettyFormatter<'static>,
        >,
    ) -> serde_json::Result<()> {
        use serde::ser::SerializeMap;
        use serde::ser::SerializeStruct;
        use serde_json::ser::Compound;
        let len = 10;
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
        if let Some(v) = &self.prev_key {
            s.serialize_key("p")?;
            s.number(|| v.0)?;
        }
        if let Some(v) = &self.next_key {
            s.serialize_key("n")?;
            s.number(|| v.0)?;
        }
        optional!("i", is_position_tpsl);
        optional!("r", resting_sz);
        optional!("O", orig_sz);
        if let Some(v) = &self.priority_rate {
            s.serialize_key("P")?;
            s.number(|| v.0)?;
        }
        s.serialize_key("u")?;
        s.map_value(|ser| ser.write_value(&self.user))?;
        time_in_force(&mut s, "t", self.tif)?;
        match &mut s {
            Compound::Map { .. } => serde_json::ser::nested(&mut s, "c", &self.core)?,
            _ => s.serialize_field("c", &self.core)?,
        }
        order_id(&mut s, "o", self.oid)?;
        SerializeStruct::end(s)
    }
}

#[inline(never)]
pub fn order_id<S: serde::ser::SerializeStruct>(
    s: &mut S,
    key: &'static str,
    id: Oid,
) -> Result<(), S::Error> {
    s.serialize_field(key, &RestingId(id.0))
}
