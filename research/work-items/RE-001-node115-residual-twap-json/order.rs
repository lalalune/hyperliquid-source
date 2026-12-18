use serde::ser::SerializeStruct;

pub struct TwapOrder<M> {
    pub user: Address,
    pub trigger: TwapInner<M>,
    pub spec: TwapSpec<M>,
    pub time: u64,
}

#[inline(never)]
fn write_timestamp<S: SerializeStruct>(
    fields: &mut S,
    key: &'static str,
    timestamp: &u64,
) -> Result<(), S::Error> {
    fields.serialize_field(key, timestamp)
}

impl<M> Serialize for TwapOrder<M> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut fields = serializer.serialize_struct("TwapOrder", 4)?;
        fields.serialize_field("u", &self.user)?;
        fields.serialize_field("t", &self.trigger)?;
        fields.serialize_field("s", &self.spec)?;
        write_timestamp(&mut fields, "T", &self.time)?;
        fields.end()
    }
}

pub struct EventTime(pub &'static str, pub u64);

impl Serialize for EventTime {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut fields = serializer.serialize_struct("EventTime", 1)?;
        write_timestamp(&mut fields, self.0, &self.1)?;
        fields.end()
    }
}
