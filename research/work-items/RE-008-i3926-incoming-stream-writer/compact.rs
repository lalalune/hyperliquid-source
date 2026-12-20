// Local specialization of the serde_json 1.0.154 array writer (MIT OR Apache-2.0).
// The only supplied projection is an infallible borrow of the fixed-width key.
#[inline(always)]
fn serialize_projected<'b, R, T, P>(&mut self, record: &'b R, project: P) -> Result<()>
where
    R: 'b,
    T: ?Sized + Serialize + 'b,
    P: FnOnce(&'b R) -> &'b T,
{
    match self {
        Compound::Map { ser, state } => {
            tri!(ser
                .formatter
                .begin_array_value(&mut ser.writer, *state == State::First)
                .map_err(Error::io));
            let value = project(record);
            *state = State::Rest;
            tri!(value.serialize(&mut **ser));
            ser.formatter
                .end_array_value(&mut ser.writer)
                .map_err(Error::io)
        }
        _ => unreachable!(),
    }
}
