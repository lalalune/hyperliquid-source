#[derive(Deserialize)] #[serde(untagged)] pub enum U1 { A{x:String,y:Value}, B(Value) }
#[inline(never)] pub fn unt(s:&str)->Result<U1,serde_json::Error>{ serde_json::from_str(s) }
