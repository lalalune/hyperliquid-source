use serde::Serialize;

#[derive(Serialize)]
struct Guard {
    last_bucket: u64,
    bucket_millis: std::num::NonZeroU64,
}

fn main() {
    rmp_serde::to_vec(&Probe).unwrap();
    std::hint::black_box(
        Guard::serialize::<
            &mut rmp_serde::Serializer<
                Vec<u8>,
                rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>,
            >,
        > as *const (),
    );
    std::hint::black_box(Guard::serialize::<&mut rmp_serde::Serializer<Vec<u8>>> as *const ());
}

// Retain the fallible writer specialization too, to exercise both writer paths.
struct Probe;

impl Serialize for Probe {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        std::hint::black_box(Guard::serialize::<S> as *const ());
        s.serialize_unit()
    }
}

#[test]
fn registry_matches_serde_at_width_transitions() {
    use dex_registry::schema::{RecentOiBucketGuard, WireMode};
    let edges = [
        0,
        1,
        127,
        128,
        255,
        256,
        65535,
        65536,
        u32::MAX as u64,
        1 << 32,
        u64::MAX,
    ];
    for last_bucket in edges {
        for &bucket_millis in &edges[1..] {
            let model = Guard {
                last_bucket,
                bucket_millis: bucket_millis.try_into().unwrap(),
            };
            let registry = RecentOiBucketGuard {
                last_bucket,
                bucket_millis,
            };
            for mode in [WireMode::Map, WireMode::Array] {
                let mut writer = rmp_serde::Serializer::new(Vec::new());
                let expected = match mode {
                    WireMode::Map => {
                        let mut named = writer.with_struct_map();
                        model.serialize(&mut named).unwrap();
                        named.into_inner()
                    }
                    WireMode::Array => {
                        model.serialize(&mut writer).unwrap();
                        writer.into_inner()
                    }
                };
                let mut encoded = Vec::new();
                registry.encode_msgpack(mode, &mut encoded);
                assert_eq!(encoded, expected, "{registry:?} {mode:?}");
            }
        }
    }
}
