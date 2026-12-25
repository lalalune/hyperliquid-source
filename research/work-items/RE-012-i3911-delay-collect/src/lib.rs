use std::collections::{BTreeMap, VecDeque, hash_map::IntoIter};
pub struct Delay {
    pub count: u64,
    pub total: f64,
    pub max: f64,
}
use location::Location;
#[derive(Clone, Copy)]
pub enum Site {
    Caller(Location),
    Named(&'static str),
}
impl Site {
    fn render(self) -> String {
        match self {
            Site::Named(x) => x.to_string(),
            Site::Caller(loc) => loc.key(),
        }
    }
}

pub enum Table {
    Small(VecDeque<(String, Delay)>),
    Large(BTreeMap<String, Delay>),
}
type Row = (String, Delay);
#[inline(never)]
pub fn build(input: IntoIter<Site, Delay>) -> Table {
    gather(input.map(|(s, d)| (s.render(), d)))
}
#[inline(always)]
fn gather(input: impl Iterator<Item = Row>) -> Table {
    let mut rows: Vec<_> = input.collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.dedup_by(
        #[inline(always)]
        |a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        },
    );
    finish(rows)
}
#[inline(always)]
fn finish(rows: Vec<Row>) -> Table {
    if rows.len() > 64 {
        Table::Large(rows.into_iter().collect())
    } else {
        let mut q = VecDeque::from(rows);
        q.shrink_to_fit();
        Table::Small(q)
    }
}
pub fn keep() {
    std::hint::black_box(build as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(i: usize) -> Row {
        (
            format!("{i:03}"),
            Delay {
                count: i as u64,
                total: 1.0,
                max: 1.0,
            },
        )
    }

    #[test]
    fn sort_and_storage_thresholds() {
        for n in [0, 1, 2, 19, 20, 21, 63, 64, 65] {
            let result = gather((0..n).rev().map(row));
            let keys: Vec<_> = match result {
                Table::Small(q) => {
                    assert!(n <= 64);
                    q.into_iter().map(|r| r.0).collect()
                }
                Table::Large(map) => {
                    assert!(n > 64);
                    map.into_keys().collect()
                }
            };
            assert_eq!(keys, (0..n).map(|i| row(i).0).collect::<Vec<_>>());
        }
    }

    #[test]
    fn count_after_collision() {
        let mut last = row(0);
        last.1.count = 999;
        let Table::Small(q) = gather((0..64).map(row).chain([last])) else {
            panic!("used input size instead of survivor count")
        };
        assert_eq!(q.len(), 64);
        assert_eq!(q[0].1.count, 999);
    }
}

#[cfg(test)]
#[test]
fn rendered_keys() {
    let name = "a::β::4294967295";
    let loc = Location {
        file: "a//β/",
        line: u32::MAX,
    };
    assert_eq!(Site::Caller(loc).render(), name);
    assert_eq!(Site::Named(name).render(), name);
    assert_eq!(Site::Named("/").render(), "/");
    assert_eq!(Site::Named("").render(), "");
    assert_eq!(Site::Caller(Location { file: "", line: 0 }).render(), ":0");
}
