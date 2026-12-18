#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Table {
    writes: [u64; 4],
    reads: [u64; 27],
    hash: [[u8; 2]; 1024],
    count: u64,
    bytes: u64,
}
enum Failure {
    Plain0,
    Plain1,
    Other(anyhow::Error),
    Db(String),
    Text(String),
}
type Element = Vec<u8>;
extern "Rust" {
    fn xof(e: Element) -> [[u8; 2]; 1024];
}
#[inline(never)]
fn expand(e: Element) -> [[u8; 2]; 1024] {
    unsafe { xof(e) }
}
macro_rules! erase {
    ($mod:ident,$key:ty,$val:ty,$get:ident,$hash:ident,$del:ident,$remove:ident) => {
        mod $mod {
            use super::*;
            extern "Rust" {
                fn $get(t: &[u64; 27], k: $key) -> Result<Option<$val>, Failure>;
                fn $hash(k: &$key, v: &$val) -> Element;
                fn $del(t: &mut Table, k: &$key);
            }
            #[inline(never)]
            fn lookup(t: &[u64; 27], k: $key) -> Result<Option<$val>, Failure> {
                unsafe { $get(t, k) }
            }
            #[inline(never)]
            fn element(k: &$key, v: &$val) -> Element {
                unsafe { $hash(k, v) }
            }
            #[inline(never)]
            fn delete(t: &mut Table, k: &$key) {
                unsafe { $del(t, k) }
            }
            #[no_mangle]
            pub fn $remove(t: &mut Table, k: &$key) -> bool {
                match lookup(&t.reads, *k) {
                    Ok(None) => return false,
                    Ok(Some(ref v)) => {
                        let e = element(k, v);
                        t.count = t.count.saturating_sub(1);
                        t.bytes = t.bytes.saturating_sub(e.len() as u64);
                        let mask = expand(e);
                        for i in 0..1024 {
                            t.hash[i] = u16::from_be_bytes(t.hash[i])
                                .wrapping_sub(u16::from_be_bytes(mask[i]))
                                .to_be_bytes();
                        }
                    }
                    Err(_e) => {}
                }
                delete(t, k);
                true
            }
        }
    };
}
erase!(
    slot,
    [u64; 7],
    [u64; 4],
    get_slot,
    hash_slot,
    del_slot,
    remove_slot
);
erase!(
    account,
    [u8; 20],
    [u64; 9],
    get_account,
    hash_account,
    del_account,
    remove_account
);
