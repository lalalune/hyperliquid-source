use serde::{Serialize, Serializer, ser::SerializeMap};
use serde_json::ser::{Compound, PrettyFormatter};
use std::hint::black_box;
type Fields<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;
type Pretty<'a> = serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'a>>;
#[derive(Serialize, Default, PartialEq)]
struct Wei(u64);
#[derive(Serialize, Default, PartialEq)]
struct Share(u64);
#[derive(Serialize)]
struct ReserveIndex(u64);
fn zero<T: Default + PartialEq>(x: &T) -> bool {
    *x == T::default()
}
#[derive(Serialize)]
struct UserTokenLegState {
    #[serde(skip_serializing_if = "zero")]
    b: Wei,
    #[serde(skip_serializing_if = "zero")]
    s: Share,
}
#[derive(Serialize)]
struct ReserveLegState {
    #[serde(skip_serializing_if = "zero")]
    t: Share,
    #[serde(skip_serializing_if = "zero")]
    m: Wei,
    #[serde(skip_serializing_if = "zero")]
    u: Wei,
    i: ReserveIndex,
}
#[derive(Serialize)]
struct LegMap<T>([T; 2]);
fn collect(s: &mut Pretty, ip: &std::net::Ipv4Addr) -> serde_json::Result<()> {
    s.collect_str(ip)
}
fn compact(s: &mut serde_json::Serializer<&mut Vec<u8>>, v: u64) -> serde_json::Result<()> {
    s.serialize_u64(v)
}
fn main() {
    black_box(collect as *const ());
    black_box(compact as *const ());
    black_box(LegMap::<ReserveLegState>::serialize::<&mut Pretty> as *const ());
    black_box(LegMap::<UserTokenLegState>::serialize::<&mut Pretty> as *const ());
    black_box(ReserveLegState::serialize::<&mut Pretty> as *const ());
    black_box(UserTokenLegState::serialize::<&mut Pretty> as *const ());
    black_box(Fields::serialize_entry::<str, Wei> as *const ());
    black_box(Fields::serialize_entry::<str, Share> as *const ());
    black_box(Fields::serialize_entry::<str, u64> as *const ());
    black_box(Fields::serialize_entry::<str, ReserveIndex> as *const ());
    black_box(Fields::serialize_entry::<str, String> as *const ());
    black_box(Vec::<u64>::reserve as *const ());
}
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn leg_order_and_omissions() {
        let users = LegMap([
            UserTokenLegState {
                b: Wei(0),
                s: Share(0),
            },
            UserTokenLegState {
                b: Wei(u64::MAX),
                s: Share(1),
            },
        ]);
        let reserves = LegMap([
            ReserveLegState {
                t: Share(1),
                m: Wei(0),
                u: Wei(2),
                i: ReserveIndex(3),
            },
            ReserveLegState {
                t: Share(0),
                m: Wei(4),
                u: Wei(0),
                i: ReserveIndex(0),
            },
        ]);
        assert_eq!(size_of::<UserTokenLegState>(), 16);
        assert_eq!(size_of::<ReserveLegState>(), 32);
        assert_eq!(
            serde_json::to_string_pretty(&users).unwrap(),
            "[\n  {},\n  {\n    \"b\": 18446744073709551615,\n    \"s\": 1\n  }\n]"
        );
        assert_eq!(
            serde_json::to_string_pretty(&reserves).unwrap(),
            "[\n  {\n    \"t\": 1,\n    \"u\": 2,\n    \"i\": 3\n  },\n  {\n    \"m\": 4,\n    \"i\": 0\n  }\n]"
        );
    }
}
