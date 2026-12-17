use node115_owned_db_open::{
    family::{FamilyDescriptor, PreparedFamilies},
    resources::RetainedOptions,
};
use std::{
    io::{self, BufRead},
    sync::Arc,
};

struct Trace(char, usize);
impl Drop for Trace {
    fn drop(&mut self) {
        print!(" {}{}", self.0, self.1);
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|x| x.parse::<usize>().unwrap());
        let [n, period, mode, dirs, refs] = std::array::from_fn(|_| it.next().unwrap());
        let opts = |i| RetainedOptions::<Trace, ()> {
            environment: Some(Arc::new(Trace('r', i))),
            primary_cache: None,
            block: None,
        };
        let descriptors = (0..n)
            .map(|i| FamilyDescriptor {
                retained: opts(i + 1),
                native: i + 2,
                name: format!("k{}", i % period),
            })
            .collect();
        let prepared = PreparedFamilies::prepare(&opts(0), descriptors, || Some(1));
        let db = match mode {
            1 => Err(()),
            2 => Ok(0),
            _ => Ok(97),
        };
        let result = prepared.open_with_families(
            b"storage",
            || db,
            |_, _, _, out| {
                for (i, h) in out.iter_mut().enumerate() {
                    *h = i + 10;
                }
                if mode == 3 {
                    out[0] = 0;
                }
                db
            },
            |_| {},
            |word| Trace('h', word),
        );
        if let Ok(opened) = result {
            let dir = (dirs != 0).then(|| Arc::new(Trace('d', 0)));
            let extra = if dirs == 2 { dir.clone() } else { None };
            let owner = opened.into_shared(dir, |db| print!(" c{db}"));
            let weak = Arc::downgrade(&owner);
            assert_eq!(owner.opened().path, b"storage");
            assert_eq!(owner.directory().is_some(), dirs != 0);
            let others = vec![owner.clone(); refs];
            print!(" A");
            drop(owner);
            print!(" B");
            drop(others);
            assert!(weak.upgrade().is_none());
            print!(" C");
            drop(extra);
        }
        println!();
    }
}
