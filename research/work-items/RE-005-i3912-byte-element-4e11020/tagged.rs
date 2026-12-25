//! The reader that serde's derive writes for `#[serde(tag = "type")]`, written out here, so that its `deserialize` can carry
//! an ordinary `#[inline]`. The derive has no setting for that.
macro_rules! tagged {
    ($(#[$_m:meta])* pub enum $N:ident { $($(#[$a:meta])* $V:ident($T:ty),)* }) => {
        pub enum $N { $($V($T),)* }

        /// The value of `type`.
        #[derive(serde::Deserialize)]
        #[serde(variant_identifier, rename_all = "camelCase")]
        enum Tag { $($(#[$a])* $V,)* }

        impl<'de> serde::Deserialize<'de> for $N {
            #[inline]
            fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
                use serde::__private229::de::{ContentDeserializer, TaggedContentVisitor};
                let visitor = TaggedContentVisitor::<Tag>::new("type", concat!("internally tagged enum ", stringify!($N)));
                let (tag, content) = input.deserialize_any(visitor)?;
                let content = ContentDeserializer::<D::Error>::new(content);
                match tag {
                    $(Tag::$V => <$T as serde::Deserialize>::deserialize(content).map($N::$V),)*
                }
            }
        }
    };
}
