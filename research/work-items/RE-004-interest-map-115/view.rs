// SPDX-License-Identifier: MIT
// Expose the clone as a function value to preserve its Rust result ABI.
#[unsafe(no_mangle)]
pub fn mark_cloner() -> for<'a> fn(std::slice::Iter<'a, Row>) -> Vec<Row> {
    marks
}

#[cfg(test)]
mod view_tests {
    use super::*;
    #[test]
    fn owned_copy() {
        let mut input = vec![(4, 1), (7, 9), (2, 6)];
        let out = mark_cloner()(input.iter());
        input[1].1 = 5;
        assert_eq!(out, [(4, 1), (7, 9), (2, 6)]);
    }

    #[test]
    fn cutovers_and_stability() {
        for n in [0, 1, 2, 19, 20, 21, 22, 63, 64, 65, 66, 130] {
            for unique in [1, 2, 7, 64, 65, 130] {
                let mut input = Vec::with_capacity(512);
                let mut expected = BTreeMap::new();
                for i in 0..n {
                    let k = unique - i % unique;
                    input.push((k, i as u64));
                    expected.insert(k, i as u64);
                }
                let sorted_copy = sort::ordered(input.clone());
                assert!(sorted_copy.windows(2).all(|p| p[0] < p[1]));
                match prices(input) {
                    Prices::Ring(rows) => {
                        assert!(expected.len() <= 64);
                        assert_eq!(rows.capacity(), rows.len());
                        assert!(rows.into_iter().eq(expected));
                    }
                    Prices::Tree(rows) => {
                        assert!(expected.len() > 64);
                        assert_eq!(rows, expected);
                    }
                }
            }
        }
    }

    #[test]
    fn only_asset_selects_winner() {
        let input = vec![(usize::MAX, 5), (0, 99), (0, 3), (usize::MAX, 2), (0, 1)];
        let Prices::Ring(rows) = prices(input) else { panic!() };
        assert_eq!(rows, [(0, 1), (usize::MAX, 2)]);
    }
}
