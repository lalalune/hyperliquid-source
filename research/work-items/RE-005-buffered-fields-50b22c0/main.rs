use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
struct DecimalString(String);
#[derive(Serialize)]
struct DurationString(DecimalString);
struct Unvalidated<T>(T);
impl<T: Serialize> Serialize for Unvalidated<T> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Unvalidated", &self.0)
    }
}
type Duration = Unvalidated<DurationString>;

#[derive(Serialize)]
enum VoteGlobalAction {
    #[serde(rename = "aaa")]
    Aaa {
        g: Option<Duration>,
        v: Option<Duration>,
    },
    HH {
        h: Option<Duration>,
    },
    #[serde(rename = "bbb")]
    Bbb {
        t: Duration,
    },
}
#[derive(Serialize)]
#[serde(tag = "type")]
enum Action {
    VoteGlobalAction(VoteGlobalAction),
}
fn named(a: &Action) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(a)
}
fn compact(a: &Action) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(a)
}
fn main() {
    use serde::__private229::ser::content::SerializeStruct;
    use serde::ser::SerializeStruct as _;
    black_box(
        SerializeStruct::<rmp_serde::encode::Error>::serialize_field::<Option<Cloid>>
            as fn(_, _, _) -> _,
    );
    black_box(
        ContentSerializer::<rmp_serde::encode::Error>::serialize_newtype_struct::<Fixed>
            as fn(_, _, _) -> _,
    );
    use serde::{__private229::ser::content::ContentSerializer, Serializer};
    black_box(
        ContentSerializer::<serde_json::Error>::serialize_newtype_struct::<String>
            as fn(_, _, _) -> _,
    );
    black_box(
        ContentSerializer::<rmp_serde::encode::Error>::serialize_newtype_struct::<String>
            as fn(_, _, _) -> _,
    );
    use serde::__private229::ser::content::SerializeStructVariantAsMapValue;
    use serde::ser::SerializeStructVariant;
    type J<'a> = <&'a mut serde_json::Serializer<&'a mut Vec<u8>> as Serializer>::SerializeMap;
    type R<'a> = <&'a mut rmp_serde::Serializer<&'a mut Vec<u8>> as Serializer>::SerializeMap;
    black_box(
        SerializeStructVariantAsMapValue::<J>::serialize_field::<Option<Duration>>
            as fn(_, _, _) -> _,
    );
    black_box(
        SerializeStructVariantAsMapValue::<R>::serialize_field::<Option<Duration>>
            as fn(_, _, _) -> _,
    );
    black_box(compact as fn(&_) -> _);
    black_box(named as fn(&_) -> _);
}

use node115_alt_trading_action_serialize::bytes::Cloid as Fixed;
#[derive(Serialize)]
struct Cloid(Fixed);
