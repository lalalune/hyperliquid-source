// MIT. #115 projection of the request path. Writer is a call boundary.
use std::collections::{BTreeMap, VecDeque};
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Key = [u8; 20];
pub enum Row {
    Pending(Key),
    Trading(Key),
    Staking(Key),
}
pub enum Map {
    Ring(VecDeque<(Key, Row)>),
    Tree(BTreeMap<Key, Row>),
}
#[repr(u16)]
pub enum Error {
    Other = 0,
    Missing(String) = 0x16f,
    Large([u128; 6]) = 417,
}
type Pair = (Key, Key);
type Reply = Result<(), Error>;
mod compact {
    use super::*;
    #[inline(never)]
    pub fn locate(r: &VecDeque<(Key, Row)>, k: &Key) -> Result<usize, usize> {
        r.binary_search_by_key(k, |p| p.0)
    }
    #[cfg(not(test))]
    extern "Rust" {
        fn upsert(m: &mut Map, k: Key, v: Row) -> Option<Row>;
    }
    #[inline(never)]
    pub fn write(m: &mut Map, k: Key, v: Row) -> Option<Row> {
        unsafe { upsert(m, k, v) }
    }
    #[cfg(test)]
    unsafe fn upsert(m: &mut Map, k: Key, v: Row) -> Option<Row> {
        match m {
            Map::Tree(t) => t.insert(k, v),
            Map::Ring(r) => match locate(r, &k) {
                Ok(i) => Some(std::mem::replace(&mut r[i].1, v)),
                Err(i) => {
                    r.insert(i, (k, v));
                    None
                }
            },
        }
    }
}
impl Map {
    #[inline]
    pub fn get(&self, key: Key) -> Option<&Row> {
        match self {
            Map::Ring(r) => compact::locate(r, &key)
                .ok()
                .and_then(|i| r.get(i))
                .map(|p| &p.1),
            Map::Tree(t) => t.get(&key),
        }
    }
}
#[no_mangle]
pub fn request(m: &mut Map, p: Pair) -> Reply {
    let trading = p.1;
    if trading == p.0 {
        return Err(Error::Missing(
            "Cannot link a staking user to itself".to_owned(),
        ));
    }
    if let Some(Row::Trading(_) | Row::Staking(_)) = m.get(trading) {
        return Err(Error::Missing(
            "Trading user already has a link established".to_owned(),
        ));
    }
    if let Some(Row::Trading(_) | Row::Staking(_)) = m.get(p.0) {
        return Err(Error::Missing(
            "Staking user already has a link established".to_owned(),
        ));
    }
    compact::write(m, trading, Row::Pending(p.0));
    Ok(())
}
#[cfg(not(test))]
fn main() {
    std::hint::black_box(request as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout() {
        use std::mem::size_of;
        assert_eq!(size_of::<Row>(), 21);
        assert_eq!(size_of::<Option<Row>>(), 21);
        assert_eq!(size_of::<(Key, Row)>(), 41);
        assert_eq!(size_of::<Map>(), 32);
        assert_eq!(size_of::<Reply>(), 112);
    }
    fn insert(m: &mut Map, k: Key, tag: u8) {
        let peer = [42; 20];
        let r = match tag {
            0 => Row::Pending(peer),
            1 => Row::Trading(peer),
            2 => Row::Staking(peer),
            _ => return,
        };
        compact::write(m, k, r);
    }
    fn read(m: &Map, k: Key) -> (u8, Key) {
        match m.get(k) {
            Some(Row::Pending(a)) => (0, *a),
            Some(Row::Trading(a)) => (1, *a),
            Some(Row::Staking(a)) => (2, *a),
            None => (3, [0; 20]),
        }
    }
    #[test]
    fn precedence_and_replacement() {
        for tree in [false, true] {
            for st in 0..4 {
                for tr in 0..4 {
                    let mut m = if tree {
                        Map::Tree(BTreeMap::new())
                    } else {
                        Map::Ring(VecDeque::new())
                    };
                    for i in 1..32 {
                        insert(&mut m, [i; 20], 1)
                    }
                    let a = [0; 20];
                    let mut b = a;
                    b[19] = 1;
                    insert(&mut m, a, st);
                    insert(&mut m, b, tr);
                    let before = (read(&m, a), read(&m, b));
                    assert!(
                        matches!(request(&mut m,(a,a)),Err(Error::Missing(s)) if s=="Cannot link a staking user to itself")
                    );
                    assert_eq!(before, (read(&m, a), read(&m, b)));
                    let result = request(&mut m, (a, b));
                    if matches!(tr, 1 | 2) {
                        assert!(
                            matches!(result,Err(Error::Missing(s)) if s=="Trading user already has a link established")
                        );
                    } else if matches!(st, 1 | 2) {
                        assert!(
                            matches!(result,Err(Error::Missing(s)) if s=="Staking user already has a link established")
                        );
                    } else {
                        assert!(result.is_ok());
                        assert_eq!(read(&m, a), before.0);
                        assert_eq!(read(&m, b), (0, a));
                        continue;
                    }
                    assert_eq!(before, (read(&m, a), read(&m, b)));
                }
            }
        }
    }
}
