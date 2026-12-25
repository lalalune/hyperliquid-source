// RE-011 #3922. The caller reuses the preceding IP lookup witness. MIT.
use std::sync::Arc;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone)]
pub struct Table {
    prefix: Vec<u8>,
    db: Arc<archive::Handle>,
    flag: u8,
}

#[derive(Clone)]
pub struct Store {
    first: Table,
    second: Table,
    third: Table,
}

const _: () = {
    assert!(size_of::<Table>() == 40 && size_of::<Store>() == 120);
    assert!(std::mem::offset_of!(Table, prefix) == 0);
    assert!(std::mem::offset_of!(Table, db) == 24);
    assert!(std::mem::offset_of!(Table, flag) == 32);
    assert!(std::mem::offset_of!(Store, first) == 0);
    assert!(std::mem::offset_of!(Store, second) == 40);
    assert!(std::mem::offset_of!(Store, third) == 80);
};

mod database {
    use super::Store;

    #[inline(never)]
    pub fn snapshot(src: &Store) -> Store {
        src.clone()
    }
}
use database::snapshot;

fn main() {
    black_box(snapshot as fn(&Store) -> Store);
    let db = Arc::new(archive::Handle(23));
    let reader = Table {
        prefix: Vec::new(),
        db,
        flag: 0,
    };
    let src = Store {
        first: reader.clone(),
        second: reader.clone(),
        third: reader,
    };
    let ext = Extensions::default();
    let _ = black_box(context(black_box(&src), black_box(Some(&ext))));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn table(prefix: Vec<u8>, flag: u8) -> Table {
        Table {
            prefix,
            db: Arc::new(archive::Handle(flag.into())),
            flag,
        }
    }

    fn check(src: &Store, count: usize) {
        for t in [&src.first, &src.second, &src.third] {
            assert_eq!(Arc::strong_count(&t.db), count);
        }
    }

    #[test]
    fn three_independent_prefixes_and_shared_handles() {
        // Exercise the zero/nonzero split independently on all three prefixes.
        for mask in 0..8 {
            let new = |i: u8| {
                let mut prefix = Vec::with_capacity(31);
                if mask & (1 << i) != 0 {
                    prefix.resize(i as usize + 1, i + 7);
                }
                table(prefix, i)
            };
            let src = Store {
                first: new(0),
                second: new(1),
                third: new(2),
            };
            check(&src, 1);
            let mut copy = snapshot(&src);
            check(&src, 2);
            for (original, cloned) in [
                (&src.first, &mut copy.first),
                (&src.second, &mut copy.second),
                (&src.third, &mut copy.third),
            ] {
                assert_eq!(cloned.prefix, original.prefix);
                assert_eq!(cloned.flag, original.flag);
                assert!(Arc::ptr_eq(&cloned.db, &original.db));
                assert_eq!(cloned.prefix.capacity(), original.prefix.len());
                if !original.prefix.is_empty() {
                    assert_ne!(cloned.prefix.as_ptr(), original.prefix.as_ptr());
                    cloned.prefix[0] ^= 1;
                    assert_ne!(cloned.prefix, original.prefix);
                }
            }
            drop(copy);
            check(&src, 1);
        }
    }

    #[test]
    fn lookup_releases_only_the_temporary_snapshot() {
        let src = Store {
            first: table(vec![], 0),
            second: table(vec![0], 1),
            third: table(vec![1, 2], 0),
        };
        let mut ext = Extensions::default();
        let key = TypeId::of::<IpAddr>();
        for e in [None, Some(&ext)] {
            assert!(matches!(context(&src, e), Err(Error::Missing)));
            check(&src, 1);
        }
        ext.insert(key, Box::new(Ipv4Addr::LOCALHOST));
        assert!(matches!(context(&src, Some(&ext)), Err(Error::Missing)));
        check(&src, 1);
        let ip = IpAddr::from([192, 0, 2, 1]);
        ext.insert(key, Box::new(ip));
        let (copy, address) = context(&src, Some(&ext)).ok().unwrap();
        assert_eq!(address, ip);
        check(&src, 2);
        drop(copy);
        check(&src, 1);
    }
}
