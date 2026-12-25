use node115_alt_trading_action_serialize::{
    unvalidated::{Unvalidated, UnvalidatedString},
    validator::{CSigner, CValidatorProfile, NodeIp},
};
use serde::{ser::SerializeStructVariant, Serialize, Serializer};
use serde_json::ser::{PrettyFormatter, Serializer as Writer};
use std::hint::black_box;
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type P<'a, 'b, 'c> = &'a mut Writer<&'b mut Vec<u8>, PrettyFormatter<'c>>;
type Fields<'a, 'b, 'c> = <P<'a, 'b, 'c> as Serializer>::SerializeStructVariant;

#[inline(never)]
fn field<R: SerializeStructVariant, T: Serialize>(
    r: &mut R,
    k: &'static str,
    t: &T,
) -> Result<(), R::Error> {
    r.serialize_field(k, t)
}

enum CValidatorAction {
    Register(Unvalidated<CValidatorProfile>, bool, u64),
    ChangeProfile(
        Option<NodeIp>,
        Option<UnvalidatedString>,
        Option<UnvalidatedString>,
        bool,
        Option<bool>,
        Option<Unvalidated<u64>>,
        Option<CSigner>,
    ),
    Unregister,
}
impl Serialize for CValidatorAction {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let n = "CValidatorAction";
        match self {
            Self::Register(p, b, w) => {
                let r = s.serialize_struct_variant(n, 0, "register", 3)?;
                emit(r, p, b, w)
            }
            Self::ChangeProfile(ip, name, desc, b, d, c, sig) => {
                let mut r = s.serialize_struct_variant(n, 1, "changeProfile", 7)?;
                r.serialize_field("node_ip", ip)?;
                r.serialize_field("name", name)?;
                r.serialize_field("description", desc)?;
                field(&mut r, "unjailed", b)?;
                field(&mut r, "disable_delegations", d)?;
                field(&mut r, "commission_bps", c)?;
                r.serialize_field("signer", sig)?;
                Ok(r.close())
            }
            Self::Unregister => s.serialize_unit_variant(n, 2, "unregister"),
        }
    }
}
fn main() {
    black_box(CValidatorAction::serialize::<P> as fn(_, _) -> _);
    black_box(CValidatorProfile::serialize::<P> as fn(_, _) -> _);
    black_box(Vec::<u64>::reserve as fn(_, usize));
    black_box(field::<Fields, bool> as fn(_, _, _) -> _);
    black_box(field::<Fields, Option<bool>> as fn(_, _, _) -> _);
    black_box(field::<Fields, Option<Unvalidated<u64>>> as fn(_, _, _) -> _);
}

#[inline(always)]
fn emit<R: SerializeStructVariant>(
    mut r: R,
    p: &Unvalidated<CValidatorProfile>,
    b: &bool,
    w: &u64,
) -> Result<R::Ok, R::Error> {
    r.serialize_field("profile", p)?;
    r.serialize_field("unjailed", b)?;
    r.serialize_field("initial_wei", w)?;
    Ok(r.close())
}
