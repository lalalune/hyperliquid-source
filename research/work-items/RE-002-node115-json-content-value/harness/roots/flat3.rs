#[derive(Deserialize)] pub struct S5 { pub x: String, pub y:u64, #[serde(flatten)] pub m: BTreeMap<String,Value> }
#[inline(never)] pub fn flat3(s:&[u8])->Result<S5,rmp_serde::decode::Error>{ rmp_serde::from_slice(s) }
