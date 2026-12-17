use node115_base::l1_map::L1Map;
use std::collections::BTreeSet;
type Key = [u8; 20];
type Weights = L1Map<Key, u64>;
use node115_base::l1_map::Iter as Rows;
fn values(weights: &Weights) -> impl Iterator<Item = u64> {
    match weights {
        L1Map::Small(d) => Rows::Small(d.iter()),
        L1Map::Large(b) => Rows::Large(b.iter()),
    }
    .map(|(_, v)| *v)
}
#[inline(never)]
fn selected_sum<'a>(mut values: impl Iterator<Item = &'a u64>) -> Option<u64> {
    values.try_fold(0u64, |s, &v| s.checked_add(v))
}
mod fold {
    use super::*;
    #[inline(never)]
    #[track_caller]
    pub fn compare_weights<'a>(
        keys: impl Iterator<Item = &'a u64>,
        rows: impl Iterator<Item = u64>,
    ) -> bool {
        let basis = selected_sum(keys);
        let mut total = 0u64;
        for weight in rows {
            let Some(sum) = total.checked_add(weight) else {
                return false;
            };
            total = sum;
        }
        basis.is_some_and(|x| u128::from(total) * 2 < u128::from(x) * 3)
    }
}
#[inline(never)]
pub fn selected_weight_exceeds_two_thirds(weights: &Weights, selected: &BTreeSet<Key>) -> bool {
    fold::compare_weights(
        selected.iter().filter_map(|key| weights.get(key)),
        values(weights),
    )
}
