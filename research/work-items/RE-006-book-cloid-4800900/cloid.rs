#[derive(Default)]
pub struct CloidTracker {
    pub user_trackers: SeqMap<User, UserCloidTracker>,
}

impl<'de> Deserialize<'de> for CloidTracker {
    #[inline(always)]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Trackers;
        impl<'de> serde::de::Visitor<'de> for Trackers {
            type Value = CloidTracker;
            fn expecting(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
                out.write_str("struct CloidTracker")
            }
            #[inline(always)]
            fn visit_u8<E: serde::de::Error>(self, byte: u8) -> Result<CloidTracker, E> {
                Err(E::invalid_type(serde::de::Unexpected::Unsigned(u64::from(byte)), &self))
            }
            fn visit_seq<S: serde::de::SeqAccess<'de>>(self, mut seq: S) -> Result<CloidTracker, S::Error> {
                let user_trackers = seq.next_element()?.ok_or_else(|| {
                    serde::de::Error::invalid_length(0, &"struct CloidTracker with 1 element")
                })?;
                Ok(CloidTracker { user_trackers })
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<CloidTracker, M::Error> {
                #[derive(De)]
                #[serde(field_identifier)]
                enum Key {
                    #[serde(rename = "user_trackers")]
                    Users,
                    #[serde(other)]
                    Other,
                }
                let mut users = None;
                while let Some(key) = map.next_key::<Key>()? {
                    match key {
                        Key::Users => {
                            if users.is_some() {
                                return Err(serde::de::Error::duplicate_field("user_trackers"));
                            }
                            users = Some(map.next_value()?);
                        }
                        Key::Other => { map.next_value::<serde::de::IgnoredAny>()?; }
                    }
                }
                let user_trackers = users.ok_or_else(|| serde::de::Error::missing_field("user_trackers"))?;
                Ok(CloidTracker { user_trackers })
            }
        }
        d.deserialize_struct("CloidTracker", &["user_trackers"], Trackers)
    }
}
