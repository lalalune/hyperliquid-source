use node115_alt_trading_action_serialize::{user::Time as Inner, validator::CSigner};
use serde::Serialize;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum Action {
    #[serde(rename = "CSignerAction")]
    CSigner(signer::CSignerAction),
}
mod signer {
    use super::*;
    #[derive(Serialize)]
    pub struct Time(pub Inner);

    pub enum CSignerAction {
        UnjailSelf,
        JailSelf,
        VoteJail { signer: CSigner, jail_until: Time },
    }
    impl Serialize for CSignerAction {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStructVariant;
            match self {
                Self::UnjailSelf => s.serialize_unit_variant("CSignerAction", 0, "unjailSelf"),
                Self::JailSelf => s.serialize_unit_variant("CSignerAction", 1, "jailSelf"),
                Self::VoteJail { signer, jail_until } => {
                    let mut st = s.serialize_struct_variant("CSignerAction", 2, "voteJail", 2)?;
                    st.serialize_field("signer", signer)?;
                    st.serialize_field("jail_until", jail_until)?;
                    st.end()
                }
            }
        }
    }
}
fn main() {
    use node115_alt_trading_action_serialize::types::H160;
    use serde::{__private229::ser::content::ContentSerializer, Serializer};
    use std::hint::black_box;
    type Named<'a> = serde::__private229::ser::TaggedSerializer<
        &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>,
    >;
    black_box(Named::serialize_unit_variant as fn(_, _, _, _) -> _);
    #[cfg(not(control))]
    black_box(Named::serialize_struct_variant as fn(_, _, _, _, _) -> _);
    black_box(
        ContentSerializer::<serde_json::Error>::serialize_newtype_struct::<H160>
            as fn(_, _, _) -> _,
    );
    black_box(
        ContentSerializer::<serde_json::Error>::serialize_newtype_struct::<Inner>
            as fn(_, _, _) -> _,
    );
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
    std::hint::black_box(serde_json::to_vec_pretty::<Action> as fn(&Action) -> _);
}
