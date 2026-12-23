#[derive(Serialize)]
struct User(record::Address);
struct Users(indexmap::IndexMap<User, FeeRow>);

impl Serialize for Users {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(&self.0)
    }
}

#[inline(never)]
fn encode(users: &Users) {
    std::hint::black_box(rmp_serde::to_vec(users).unwrap());
}

// A second use of the same borrowed key keeps the tuple element helpers shared.
#[inline(never)]
fn pairs(v: &[(&User, [u64; 1])]) {
    let mut owned = rmp_serde::Serializer::new(Vec::new());
    v.serialize(&mut owned).unwrap();
    std::hint::black_box(owned.into_inner());
    std::hint::black_box(rmp_serde::to_vec(v).unwrap());
}

fn main() {
    std::hint::black_box(pairs as fn(&[(&User, [u64; 1])]));
    std::hint::black_box(encode as fn(&Users));
}

#[cfg(test)]
mod collection {
    use super::*;
    impl PartialEq for User {
        fn eq(&self, other: &Self) -> bool {
            self.0 .0 == other.0 .0
        }
    }
    impl Eq for User {}
    impl std::hash::Hash for User {
        fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
            self.0 .0.hash(h)
        }
    }

    #[test]
    fn headers_and_stride() {
        let mut users = Users(indexmap::IndexMap::new());
        for n in 0..=16 {
            let encoded = rmp_serde::to_vec(&users).unwrap();
            let mut expected = if n < 16 {
                vec![0x90 + n]
            } else {
                vec![0xdc, 0, 16]
            };
            for k in 0..n {
                expected.extend_from_slice(b"\x92\xd9\x2a0x");
                expected.extend_from_slice(format!("{k:02x}").repeat(20).as_bytes());
                expected.push(0x90);
            }
            assert_eq!(encoded, expected);
            users.0.insert(
                User(record::Address([n; 20])),
                FeeRow {
                    r: None,
                    f: None,
                    m: L1Map::Small(Default::default()),
                    l: None,
                    t: L1Map::Small(Default::default()),
                },
            );
            let (key, row) = users.0.get_index(n as usize).unwrap();
            let base = users.0.get_index(0).unwrap().1 as *const FeeRow as usize;
            assert_eq!(row as *const FeeRow as usize - base, usize::from(n) * 256);
            assert_eq!(
                key as *const User as usize - base,
                usize::from(n) * 256 + 232
            );
        }
    }
}
