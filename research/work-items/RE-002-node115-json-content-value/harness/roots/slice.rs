#[inline(never)] pub fn slice(s:&[u8])->Result<Value,serde_json::Error>{ serde_json::from_slice(s) }
