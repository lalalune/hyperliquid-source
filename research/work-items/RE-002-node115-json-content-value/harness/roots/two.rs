#[inline(never)] pub fn two(s:&str)->Result<Value,serde_json::Error>{ serde_json::from_str(s) }
