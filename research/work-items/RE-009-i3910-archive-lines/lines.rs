//! MIT. Four typed archive rows under the direct and rolling sinks.
use base::records::{put, Liner, Writer};
use chrono::NaiveDateTime;
use payload::{Lookup, Row};
use serde::{Serialize, Serializer};
#[repr(transparent)]
struct Key([u8; 32]);
impl Serialize for Key {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut buf = const_hex::Buffer::<32, true>::new();
        s.serialize_str(buf.format(&self.0))
    }
}

use std::hint::black_box;
macro_rules! paths {
 ($($name:ident $rolling:ident: $row:ty;)*) => {
  $(
    #[inline(never)]
    fn $name(sink:&mut Liner,now:&NaiveDateTime,row:&$row){put(sink,now,row)}
    #[inline(never)]
    fn $rolling(sink:&mut Writer,now:NaiveDateTime,row:&$row){sink.write(now,row)}
  )*
  pub fn retain(){black_box(payload::parts as *const ());
    $(black_box($name as *const ());black_box($rolling as *const ());)*
  }
 }
}
paths! {
 by_block write_by_block:(Key,(),&u64);
 by_tx write_by_tx:(Key,(),&Lookup);
 daily write_daily:(NaiveDateTime,&Row);
 by_height write_by_height:((),u64,&Row);
}
