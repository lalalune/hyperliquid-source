#[inline(never)] pub fn ins(m:&mut serde_json::Map<String,Value>,k:String,v:Value)->Option<Value>{ m.insert(k,v) }
