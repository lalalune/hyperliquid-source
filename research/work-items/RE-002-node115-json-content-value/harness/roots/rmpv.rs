#[inline(never)] pub fn rmpv(s:&[u8])->Result<Value,rmp_serde::decode::Error>{ rmp_serde::from_slice(s) }
