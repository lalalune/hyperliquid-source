//! Independently authored rebuild of the node #115 Mark-list clear at 0x366cc80.
//! The compared owner prefix and diagnostic contract are established by RE-006-open-interest-gate-115.
use node115_risk_mark_clear::{OracleKind, Owner};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
#[inline(never)]
pub fn risk_mark_clear(owner: &mut Owner) {
    let origin = owner.source;
    for price in std::mem::take(&mut owner.mark) {
        let kind = OracleKind::Mark;
        let source = origin;
        let key = price.asset;
        let asset = if (0..10_000).contains(&key) {
            key as u32
        } else if (10_000..99_900_000).contains(&key) {
            std::hint::cold_path();
            (key + 100_000) as u32
        } else {
            u32::MAX
        };
        owner.messages.push(format!(
            "Missing price, keeping old {} price asset={} oracle_kind={}",
            source, asset, kind
        ));
    }
}

fn main() {
    black_box(risk_mark_clear as fn(&mut Owner));
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_risk_mark_clear::{Price, Source};

    fn owner(source: Source, assets: &[u64]) -> Owner {
        Owner {
            spot: vec![Price {
                asset: 7,
                multiplier: 70,
            }],
            mark: assets
                .iter()
                .map(|&asset| Price {
                    asset,
                    multiplier: -1,
                })
                .collect(),
            external: vec![Price {
                asset: 9,
                multiplier: 90,
            }],
            source,
            messages: vec!["prior".to_owned()],
        }
    }

    #[test]
    fn empty_clear_preserves_prior_messages_and_other_lists() {
        let mut value = owner(Source::Oracle, &[]);
        risk_mark_clear(&mut value);
        assert!(value.mark.is_empty());
        assert_eq!(value.messages, ["prior"]);
        assert_eq!(value.spot[0].asset, 7);
        assert_eq!(value.external[0].asset, 9);
    }

    #[test]
    fn clear_maps_boundary_assets_and_preserves_row_order() {
        let assets = [0, 9_999, 10_000, 99_899_999, 99_900_000, 1 << 32, u64::MAX];
        let mut value = owner(Source::Reference, &assets);
        let other_lists = (value.spot.clone(), value.external.clone());
        risk_mark_clear(&mut value);
        risk_mark_clear(&mut value);
        assert_eq!(value.mark.capacity(), 0);
        assert_eq!(other_lists, (value.spot, value.external));
        let mapped = [0, 9_999, 110_000, 99_999_999, u32::MAX, u32::MAX, u32::MAX];
        assert_eq!(value.messages.len(), assets.len() + 1);
        for (message, expected) in value.messages[1..].iter().zip(mapped) {
            assert_eq!(
                message,
                &format!(
                    "Missing price, keeping old reference price asset={expected} oracle_kind=Mark"
                )
            );
        }
        assert!(value.mark.is_empty());
    }

    #[test]
    fn oracle_source_is_not_confused_with_the_mark_kind() {
        let mut value = owner(Source::Oracle, &[42]);
        risk_mark_clear(&mut value);
        assert_eq!(
            value.messages[1],
            "Missing price, keeping old oracle price asset=42 oracle_kind=Mark"
        );
    }
}
