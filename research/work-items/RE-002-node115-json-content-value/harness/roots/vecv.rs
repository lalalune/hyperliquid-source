#[inline(never)] pub fn vecv(s:&str)->Result<Vec<Value>,serde_json::Error>{ serde_json::from_str(s) }
