// MIT. Public API witness for the forward update and allocation ownership.
use super::*;
use std::fmt::Write;

fn owner(index: usize) -> User {
    let mut addr = [0x31; 20];
    if index < 20 {
        addr[index] ^= 1;
    }
    User(addr)
}

fn scenario(n: usize, hit: bool, old_len: usize, spare: bool) {
    let mut t = SubAccountsByMaster::with_capacity(n + 1);
    for i in 0..n {
        let mut items = Vec::with_capacity(old_len + usize::from(spare));
        for j in 0..old_len {
            items.push(SubAccount {
                master: owner(i),
                sub_account_user: User([j as u8; 20]),
                name: Label(format!("row{j}").into_boxed_str().into_string()),
            });
        }
        t.insert(owner(i), items);
    }
    let master = owner(if hit { n - 1 } else { 20 });
    let mut original = String::with_capacity(33);
    original.push_str("forward");
    let input = original.as_ptr();
    let returned = append(
        &mut t,
        SubAccount {
            master,
            sub_account_user: User([0x75; 20]),
            name: Label(original),
        },
    );
    let index = t.get_index_of(&master).unwrap();
    let v = t.get(&master).unwrap();
    let last = v.last().unwrap();
    assert_eq!(returned.name.0.as_ptr(), input);
    assert_ne!(last.name.0.as_ptr(), input);
    assert_eq!(last.name.0, returned.name.0);
    assert!(last.master == returned.master && last.sub_account_user == returned.sub_account_user);
    // Compare all logical rows, in insertion order. Do not export heap pointers.
    let mut out = String::new();
    for (key, bucket) in &t {
        for b in key.0 {
            write!(out, "{b:02x}").unwrap();
        }
        write!(out, "/{}/{}/", bucket.capacity(), bucket.len()).unwrap();
        for r in bucket {
            for b in r.sub_account_user.0.into_iter().chain(r.master.0) {
                write!(out, "{b:02x}").unwrap();
            }
            write!(out, "{}:{},", r.name.0.capacity(), r.name.0).unwrap();
        }
    }
    println!(
        "{n} {} {old_len} {} {} {index} {} {out}",
        u8::from(hit),
        u8::from(spare),
        t.len(),
        returned.name.0.capacity()
    );
}

pub fn run() {
    assert_eq!(std::mem::size_of::<SubAccount>(), 64);
    assert_eq!(std::mem::size_of::<SubAccountsByMaster>(), 72);
    for n in 0..=20 {
        scenario(n, false, 1, false);
        if n != 0 {
            scenario(n, true, 1, true);
        }
    }
    for len in [0, 2, 3, 4, 9, 15] {
        scenario(3, true, len, false);
        scenario(3, true, len, true);
    }
}
