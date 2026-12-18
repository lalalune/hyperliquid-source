impl Pos {
    #[inline]
    fn set_size(&mut self, size: i64) -> Option<(Ntl, Ntl)> {
        if self.szi == size {
            return None;
        }
        let before = self.margin();
        self.szi = size;
        Some((before, self.margin()))
    }
}

#[inline(never)]
pub fn on_change(users: &mut IndexMap<[u8; 20], Agg>, key: [u8; 20], asset: u64, size: i64) {
    let Some(agg) = users.get_mut(&key) else {
        return;
    };
    let Some(p) = agg.positions.get_mut(&asset) else {
        return;
    };
    let Some((old, new)) = p.set_size(size) else {
        return;
    };
    let mut total = agg.total + new;
    total -= old;
    agg.total = total;
}

#[cfg(test)]
mod size_checks {
    use super::*;
    fn fixture(total: u64) -> IndexMap<[u8; 20], Agg> {
        let pos = Pos {
            px: 1.try_into().unwrap(),
            lo: 12,
            hi: 30,
            cap: [0; 2],
            szi: -1,
            lev: 3.try_into().unwrap(),
        };
        let positions = IndexMap::from([(5, pos)]);
        IndexMap::from([(
            [8; 20],
            Agg {
                positions,
                total: Ntl(total),
            },
        )])
    }
    #[test]
    fn stored_quantity_and_sign() {
        let key = [8; 20];
        let mut users = fixture(17);
        on_change(&mut users, [7; 20], 5, 3);
        on_change(&mut users, key, 7, 3);
        on_change(&mut users, key, 5, -1);
        assert_eq!(users[&key].total.0, 17);
        assert_eq!(users[&key].positions[&5].szi, -1);
        on_change(&mut users, key, 5, 3);
        assert_eq!(users[&key].positions[&5].szi, 3);
        assert_eq!(users[&key].total.0, 11);
        on_change(&mut users, key, 5, 0);
        assert_eq!(users[&key].total.0, 17);
    }
    #[test]
    fn addition_before_subtraction() {
        let key = [8; 20];
        for (initial, expected) in [(u64::MAX, u64::MAX - 10), (0, 0), (9, 3)] {
            let mut users = fixture(initial);
            on_change(&mut users, key, 5, 1);
            assert_eq!(users[&key].total.0, expected);
            assert_eq!(users[&key].positions[&5].szi, 1);
        }
    }
}
