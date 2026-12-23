#[derive(Deserialize)] pub struct Up { pub a: Vec<u8>, pub b: Value, pub c: Vec<String> }
#[inline(never)] pub fn up(s:&str)->Result<Up,serde_json::Error>{ serde_json::from_str(s) }
