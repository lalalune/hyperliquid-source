#[derive(Deserialize)] pub struct S3 { pub a: u32, #[serde(flatten)] pub m: BTreeMap<String,Value> }
#[inline(never)] pub fn three(s:&[u8])->Result<S3,rmp_serde::decode::Error>{ rmp_serde::from_slice(s) }
