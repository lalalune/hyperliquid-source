use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    #[serde(rename = "CSignerAction")]
    CSigner(CSignerAction),
    Retain(Retain),
}
pub struct Retain;
impl Serialize for Retain {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        black_box(CSignerAction::serialize::<S> as fn(&CSignerAction, _) -> _);
        black_box(S::serialize_struct_variant as fn(_, _, _, _, _) -> _);
        black_box(S::serialize_unit_variant as fn(_, _, _, _) -> _);
        s.serialize_unit_struct("Retain")
    }
}
#[cfg(not(named))]
fn owned<T: Serialize>(a: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    a.serialize(&mut s)?;
    Ok(s.into_inner())
}
fn main() {
    use serde::{__private229::ser::content::ContentSerializer, Serializer};
    type Buffer = ContentSerializer<rmp_serde::encode::Error>;
    black_box(
        Buffer::serialize_newtype_struct::<node115_alt_trading_action_serialize::user::Time>
            as fn(_, _, _) -> _,
    );
    black_box(
        Buffer::serialize_newtype_struct::<node115_alt_trading_action_serialize::types::H160>
            as fn(_, _, _) -> _,
    );

    #[cfg(named)]
    black_box(rmp_serde::to_vec_named::<Action> as fn(&Action) -> _);
    #[cfg(not(named))]
    black_box(owned::<Action> as fn(&Action) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}

mod signer {
    use super::*;
    use node115_alt_trading_action_serialize::{user::Time as Inner, validator::CSigner};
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
                    let mut m = s.serialize_struct_variant("CSignerAction", 2, "voteJail", 2)?;
                    m.serialize_field("signer", signer)?;
                    m.serialize_field("jail_until", jail_until)?;
                    m.end()
                }
            }
        }
    }
}
use signer::CSignerAction;
