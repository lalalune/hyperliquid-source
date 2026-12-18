impl<'a, W, F> ser::SerializeStruct for Compound<'a, W, F>
where
    W: ProbeOutput,
    F: Formatter,
{
    type Ok = ();
    type Error = Error;

    #[inline(always)]
    fn serialize_field<T>(&mut self, key: &'static str, value: &T) -> Result<()>
    where
        T: ?Sized + Serialize,
    {
        if key == "namedOutcomes" {
            if let Compound::Map { ser, state } = self {
                let ser = &mut **ser;
                if *state != State::First {
                    ser.writer.write_all(b",").map_err(Error::io)?;
                }
                *state = State::Rest;
                ser.writer
                    .emit_key(&mut ser.formatter, key)
                    .map_err(Error::io)?;
                ser.writer.write_all(b":").map_err(Error::io)?;
                return value.serialize(&mut *ser);
            }
        }
        match self {
            Compound::Map { .. } if key == "question" => {
                ser::SerializeMap::serialize_key(self, key)?;
                if let Compound::Map { ser, .. } = self {
                    ser.writer.write_all(b":").map_err(Error::io)?;
                    return ser.writer.emit_num(value);
                }
                unreachable!()
            }
            _ => self.ordinary(key, value),
        }
    }
    #[inline]
    fn end(self) -> Result<()> {
        match self {
            Compound::Map { .. } => ser::SerializeMap::end(self),
            #[cfg(feature = "arbitrary_precision")]
            Compound::Number { .. } => Ok(()),
            #[cfg(feature = "raw_value")]
            Compound::RawValue { .. } => Ok(()),
        }
    }
}

impl<'a, W, F> ser::SerializeStructVariant for Compound<'a, W, F>
where
    W: ProbeOutput,
    F: Formatter,
{
    type Ok = ();
    type Error = Error;

    #[inline(always)]
    fn serialize_field<T>(&mut self, key: &'static str, value: &T) -> Result<()>
    where
        T: ?Sized + Serialize,
    {
        match *self {
            Compound::Map { .. } if key == "question" || key == "outcome" => {
                ser::SerializeMap::serialize_key(self, key)?;
                if let Compound::Map { ser, .. } = self {
                    ser.writer.write_all(b":").map_err(Error::io)?;
                    return ser.writer.emit_num(value);
                }
                unreachable!()
            }
            Compound::Map { .. } => ser::SerializeStruct::serialize_field(self, key, value),
            #[cfg(feature = "arbitrary_precision")]
            Compound::Number { .. } => unreachable!(),
            #[cfg(feature = "raw_value")]
            Compound::RawValue { .. } => unreachable!(),
        }
    }

    #[inline(always)]
    fn end(self) -> Result<()> {
        self.finish_variant();
        Ok(())
    }
}
