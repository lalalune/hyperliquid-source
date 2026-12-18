// The release comparison emits objects only. Tests use the host allocator.
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};

    unsafe extern "C" {
        fn mallocx(n: usize, flags: i32) -> *mut u8;
        fn sdallocx(p: *mut u8, n: usize, flags: i32);
    }
    struct Alloc;
    unsafe impl GlobalAlloc for Alloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            mallocx(l.size(), flags(l))
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            sdallocx(p, l.size(), flags(l))
        }
    }
    fn flags(l: Layout) -> i32 {
        if l.align() <= 8 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    #[global_allocator]
    static A: Alloc = Alloc;
}
use std::collections::BTreeSet;
#[repr(u64)]
#[derive(Clone, Copy)]
pub enum Status {
    Active(u64),
    Settled(u64),
}
pub struct Link {
    pub status: Status,
    pub name: String,
    pub description: String,
}
#[repr(C)]
pub struct Spec {
    pub name: String,
    pub description: String,
    pub sides: [String; 2],
    pub quote: String,
    pub venue: Option<String>,
    pub id: u64,
    pub fee: f64,
}
pub struct Settlement {
    pub spec: Spec,
    pub fraction: f64,
    pub details: String,
    pub link: Option<Link>,
}
#[repr(C)]
pub struct Question {
    pub name: String,
    pub description: String,
    pub id: u64,
    pub fallback: u64,
    pub named: BTreeSet<u64>,
}
pub fn settlement() -> unsafe fn(*mut Option<Settlement>) {
    std::ptr::drop_in_place
}
pub fn question() -> unsafe fn(*mut Option<Question>) {
    std::ptr::drop_in_place
}
#[repr(C)]
pub struct Pair {
    pub name: String,
    pub tokens: [u64; 2],
    pub index: u64,
    pub is_canonical: bool,
}
#[repr(C)]
pub struct Token {
    pub name: String,
    pub full_name: Option<String>,
    pub deployer_label: Option<String>,
    pub index: u64,
    pub token_id: [u8; 16],
    pub fee_share: f64,
    // Reference-free bytes in the ownership model. No scalar decoding claim.
    pub remaining: [u8; 58],
    pub is_canonical: bool,
    pub sz_decimals: u8,
    pub wei_decimals: u8,
}
pub struct SpotMeta {
    pub universe: Vec<Pair>,
    pub tokens: Vec<Token>,
}
pub fn spot() -> unsafe fn(*mut SpotMeta) {
    std::ptr::drop_in_place
}
#[repr(C)]
pub struct Auction {
    pub current: Option<f64>,
    pub end: Option<f64>,
    pub start_time: u64,
    pub duration: u64,
    pub start: f64,
}
#[repr(C)]
pub struct AuctionReply {
    pub states: Vec<Option<[u8; 4]>>,
    pub auctions: Vec<Auction>,
}
pub fn auctions() -> unsafe fn(*mut Option<AuctionReply>) {
    std::ptr::drop_in_place
}
fn main() {
    std::hint::black_box(auctions());
    std::hint::black_box(spot());
    std::hint::black_box((settlement(), question()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    #[test]
    fn nested_tags_and_storage() {
        assert_eq!(size_of::<Option<Settlement>>(), 256);
        assert_eq!(offset_of!(Settlement, link), 0);
        assert_eq!(offset_of!(Link, status), 0);
        assert_eq!(offset_of!(Link, name), 16);
        assert_eq!(offset_of!(Link, description), 40);
        assert_eq!(offset_of!(Settlement, spec), 64);
        assert_eq!(offset_of!(Spec, venue), 120);
        assert_eq!(offset_of!(Settlement, details), 224);
        assert_eq!(offset_of!(Settlement, fraction), 248);
    }
    #[test]
    fn question_tree() {
        assert_eq!(size_of::<Option<Question>>(), 88);
        assert_eq!(offset_of!(Question, named), 64);
        assert_eq!(offset_of!(Question, fallback), 56);
    }
    #[test]
    fn spot_vectors() {
        assert_eq!(size_of::<SpotMeta>(), 48);
        assert_eq!(offset_of!(SpotMeta, tokens), 24);
        assert_eq!(size_of::<Pair>(), 56);
        assert_eq!(offset_of!(Pair, index), 40);
        assert_eq!(offset_of!(Pair, is_canonical), 48);
        assert_eq!(size_of::<Token>(), 168);
        assert_eq!(offset_of!(Token, full_name), 24);
        assert_eq!(offset_of!(Token, deployer_label), 48);
        assert_eq!(offset_of!(Token, index), 72);
        assert_eq!(offset_of!(Token, sz_decimals), 163);
        assert_eq!(offset_of!(Token, wei_decimals), 164);
    }

    #[test]
    fn auction_reply_vectors() {
        assert_eq!(size_of::<Option<AuctionReply>>(), 48);
        assert_eq!(offset_of!(AuctionReply, auctions), 24);
        assert_eq!(size_of::<Option<[u8; 4]>>(), 5);
        assert_eq!(size_of::<Auction>(), 56);
        assert_eq!(offset_of!(Auction, start_time), 32);
        assert_eq!(offset_of!(Auction, duration), 40);
        assert_eq!(offset_of!(Auction, start), 48);
    }

    #[test]
    fn release_paths() {
        for link in [
            None,
            Some(Link {
                status: Status::Active(0),
                name: String::new(),
                description: "a".into(),
            }),
            Some(Link {
                status: Status::Settled(u64::MAX),
                name: "b".into(),
                description: String::new(),
            }),
        ] {
            for venue in [None, Some(String::new()), Some("test".into())] {
                let spec = Spec {
                    name: "n".into(),
                    description: String::new(),
                    sides: ["a".into(), "b".into()],
                    quote: "q".into(),
                    venue,
                    id: 0,
                    fee: 0.0,
                };
                let link = link.as_ref().map(|q| Link {
                    status: q.status,
                    name: q.name.clone(),
                    description: q.description.clone(),
                });
                drop(std::hint::black_box(Some(Settlement {
                    spec,
                    fraction: 1.0,
                    details: "d".into(),
                    link,
                })));
            }
        }
        for n in [0, 1, 100] {
            drop(std::hint::black_box(Some(Question {
                name: "n".into(),
                description: "d".into(),
                id: 1,
                fallback: 0,
                named: (0..n).collect(),
            })));
        }
    }
}
