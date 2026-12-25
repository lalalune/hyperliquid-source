#[derive(Deserialize)] pub struct S1 { pub a: u32, #[serde(flatten)] pub m: BTreeMap<String,Value> }
#[inline(never)] pub fn one(s:&str)->Result<S1,serde_json::Error>{ serde_json::from_str(s) }
