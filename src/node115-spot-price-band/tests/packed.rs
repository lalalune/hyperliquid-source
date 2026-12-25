use node115_spot_price_band::packed::*;

fn row<const N: usize>(offset: usize, value: u64) -> [u8; N] {
    let mut bytes = [0x55; N];
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    bytes
}

#[test]
fn two_maps_wrap_collision_and_error_priority() {
    let key = u64::MAX - 1;
    let value = 1u64 << 63;
    let tokens = [[0; 32], row(0, key)];
    let mut routes = [[0; 24], row(8, key)];
    routes[1][16..].copy_from_slice(&value.to_le_bytes());
    let available = [[0; 160], row(152, value)];
    let mut controls = [0xff; 32];
    controls[15] = 31;
    controls[0] = 31;
    controls.copy_within(..16, 16);
    let mut indices = [u64::MAX; 16];
    indices[0] = 0;
    indices[15] = 1;
    let mut second = [0xff; 32];
    second[2] = 127;
    second.copy_within(..16, 16);
    let mut other = [u64::MAX; 16];
    other[13] = 1;
    let mut meta = Metadata {
        tokens: &tokens,
        excluded: Exclusions::Flat(&[]),
        routes: Entries {
            rows: &routes,
            probe: Some(Probe {
                hash: (31 << 57) | 15,
                indices: &indices,
                controls: &controls,
            }),
        },
        available: Entries {
            rows: &available,
            probe: Some(Probe {
                hash: (127 << 57) | 2,
                indices: &other,
                controls: &second,
            }),
        },
    };
    let check = |m: &Metadata<'_>, a| spot(m, 1, a, 0, f64::NAN).map(|d| d.status);
    assert_eq!(check(&meta, 99_999_000), Ok(0x1a2));
    assert_eq!(check(&meta, 99_999_001), Ok(0x100));
    meta.available.probe.as_mut().unwrap().hash ^= 1 << 57;
    assert_eq!(check(&meta, 0), Ok(0x195));
    meta.routes.probe.as_mut().unwrap().hash ^= 1 << 57;
    assert_eq!(check(&meta, 0), Ok(0x63));
    meta.routes.probe.as_mut().unwrap().hash ^= 1 << 57;
    meta.routes.probe.as_mut().unwrap().indices = &[2; 16];
    assert_eq!(check(&meta, 0), Err(Error::EntryIndex(2)));
    let excluded = [key];
    meta.excluded = Exclusions::Flat(&excluded);
    assert_eq!(check(&meta, 0), Ok(0x195));
    assert_eq!(spot(&meta, 2, 0, 0, 0.0), Err(Error::TokenIndex));
}

#[test]
fn triangular_probe_and_singleton() {
    let mut routes = [[0; 24], row(8, 7)];
    routes[1][16..].copy_from_slice(&8u64.to_le_bytes());
    let mut controls = [0x80; 80];
    controls[48] = 0xff;
    controls[49] = 3;
    let mut indices = [0; 64];
    indices[14] = 1;
    let tokens = [row(0, 7)];
    let available = [row(152, 8)];
    let mut meta = Metadata {
        tokens: &tokens,
        excluded: Exclusions::Flat(&[]),
        routes: Entries {
            rows: &routes,
            probe: Some(Probe {
                hash: 3 << 57,
                indices: &indices,
                controls: &controls,
            }),
        },
        available: Entries {
            rows: &available,
            probe: None,
        },
    };
    let check = |m: &Metadata<'_>| spot(m, 0, 1, 0, 0.0).map(|d| d.status);
    assert_eq!(check(&meta), Ok(0x1a2));
    let mut early = controls;
    early[16] = 0xff;
    meta.routes.probe.as_mut().unwrap().controls = &early;
    assert_eq!(check(&meta), Ok(0x63));
    meta.routes.probe.as_mut().unwrap().controls = &[0x80; 80];
    assert_eq!(check(&meta), Err(Error::InvalidTable));
    meta.routes.probe.as_mut().unwrap().controls = &[];
    assert_eq!(check(&meta), Err(Error::InvalidTable));
    meta.routes.rows = &routes[1..];
    assert_eq!(check(&meta), Ok(0x1a2));
    meta.available.rows = &[];
    assert_eq!(check(&meta), Ok(0x195));
    meta.routes.rows = &[];
    assert_eq!(check(&meta), Ok(0x63));
}
