#[inline(never)] pub fn hbi(m:&mut hashbrown::HashMap<String,u32>,k:String,v:u32)->Option<u32>{ m.insert(k,v) }
