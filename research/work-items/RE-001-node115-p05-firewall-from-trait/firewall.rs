/// The firewall allow-list read by `read_from_file` (caller 0x26a3cb0): a newtype around the
/// 64-entry pair map. Key and value are the layout stand-ins of model m_20 (u32 key, a
/// String-owning value); they model size, alignment and drop, not the node types themselves.
pub struct FirewallIps(pub SmallMap<u32, Owner<String, 1>>);

/// What derive(Deserialize) emits for a one-field tuple struct: the newtype path
/// (deserialize_newtype_struct -> visit_newtype_struct). Mapping SmallMap::deserialize
/// directly gives an 834-byte from_trait instead (see offline.log).
impl<'de> Deserialize<'de> for FirewallIps {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FirewallIps;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("tuple struct FirewallIps")
            }
            fn visit_newtype_struct<E: serde::Deserializer<'de>>(self, e: E) -> Result<FirewallIps, E::Error> {
                let f = SmallMap::deserialize(e)?;
                Ok(FirewallIps(f))
            }
        }
        d.deserialize_newtype_struct("FirewallIps", V)
    }
}

/// serde_json::from_str::<FirewallIps>; its out-of-line from_trait::<StrRead, FirewallIps> is the compared body.
#[no_mangle]
#[inline(never)]
pub fn fw(s: &'static str) -> Result<FirewallIps, Error> { serde_json::from_str(s) }
