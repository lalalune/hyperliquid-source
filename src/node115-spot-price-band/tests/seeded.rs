#![cfg(feature = "seeded")]
use node115_spot_price_band::packed::*;

// Rows 12 and 7 of RE-014-u64-key-hash-115/target-smoke.tsv.
fn probe(seeds: [u64; 2], observed: u64, controls: &mut [u8; 32]) -> Probe<'_, [u64; 2]> {
    let lane = (observed & 15) as usize;
    controls[lane] = (observed >> 57) as u8;
    controls[lane + 16] = controls[lane];
    Probe {
        hash: seeds,
        controls,
        indices: &[1; 16],
    }
}

#[test]
fn different_keys_and_seed_pairs() {
    let mut tokens = [[0; 32]; 2];
    tokens[1][0] = 1;
    let mut routes = [[0; 24]; 2];
    routes[1][8] = 1;
    routes[1][16] = 2;
    let mut available = [[0; 160]; 2];
    available[1][152] = 2;
    let mut first = [255; 32];
    let mut second = [255; 32];
    let mut m = Metadata {
        tokens: &tokens,
        excluded: Exclusions::Flat(&[]),
        routes: Entries {
            rows: &routes,
            probe: Some(probe([7, 2], 2927402915731482422, &mut first)),
        },
        available: Entries {
            rows: &available,
            probe: Some(probe([1, 2], 3060169812308438745, &mut second)),
        },
    };
    let status = |meta: &Metadata<'_, [u64; 2]>, a| spot_seeded(meta, 1, a, 1, 0.5).unwrap().status;
    assert_eq!(status(&m, 99_999_000), 0x1a2);
    assert_eq!(status(&m, 99_999_001), 0x100);
    m.available.probe.as_mut().unwrap().hash.swap(0, 1);
    assert_eq!(status(&m, 99_999_001), 0x195);
    m.routes.probe.as_mut().unwrap().hash.swap(0, 1);
    assert_eq!(status(&m, 99_999_001), 0x63);
}
