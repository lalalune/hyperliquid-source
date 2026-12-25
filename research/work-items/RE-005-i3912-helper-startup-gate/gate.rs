//! Mode, chain, public address membership and output flags in the two startup pollers.
#![forbid(unsafe_code)]
use std::collections::{btree_map, BTreeMap, BTreeSet};
use std::hint::black_box;
use std::sync::LazyLock;
pub type Address = [u8; 20];
#[path = "../../../src/l1-shared/src/chain_ext.rs"]
pub mod ext;
use ext::GATED_TAG3_ADDRESSES as ADDRESSES;
type Members = BTreeMap<Address, ()>;
type MembersIter = btree_map::Iter<'static, Address, ()>;
#[inline(never)]
fn build_set() -> BTreeSet<Address> {
    const ITEM0: Address = ADDRESSES[0];
    const ITEM1: Address = ADDRESSES[1];
    const ITEM2: Address = ADDRESSES[2];
    const ITEM3: Address = ADDRESSES[3];
    const ITEM4: Address = ADDRESSES[4];
    let mut members = BTreeSet::new();
    members.insert(ITEM0);
    members.insert(ITEM1);
    members.insert(ITEM2);
    members.insert(ITEM3);
    members.insert(ITEM4);
    members
}
// The consumer uses only the key. A map with a unit value keeps both iterator
// return registers observable. The concrete original collection type is inferred.
static VALIDATORS: LazyLock<Members> =
    LazyLock::new(|| ADDRESSES.into_iter().map(|k| (k, ())).collect());

#[repr(C)]
// Opaque regions model the observed field offsets. Only the Option niche is used.
struct Scope {
    opaque_00: [u8; 0x38],
    pub mode: u8,
    opaque_39: [u8; 0x27],
    pub writes: [bool; 5],
    opaque_65: [u8; 13],
    pub chain: u8,
    pub extra: Option<Vec<u8>>,
}
const _: () = {
    assert!(std::mem::offset_of!(Scope, mode) == 0x38);
    assert!(std::mem::offset_of!(Scope, writes) == 0x60);
    assert!(std::mem::offset_of!(Scope, chain) == 0x72);
    assert!(std::mem::offset_of!(Scope, extra) == 0x78);
};
#[repr(align(16))]
struct Aligned(Address);
#[inline(never)]
fn copied_address(a: &Address) -> Address {
    *a
}
#[inline(never)]
fn advance(set: &mut MembersIter) -> Option<(&'static Address, &'static ())> {
    set.next()
}
#[inline(never)]
fn startup(config: &Scope, input: &Address) -> bool {
    if config.mode == 2 {
        return true;
    }
    let address = Aligned(copied_address(input));
    black_box(&address);
    if config.chain == 3 {
        let mut iter = VALIDATORS.iter();
        while let Some((key, ())) = advance(&mut iter) {
            if *key == address.0 {
                return true;
            }
        }
        let [write_trades, write_fills, write_raw_book_diffs, write_order_statuses, write_misc_events] =
            config.writes;
        let write_user_clearinghouse_states = &config.extra;
        return !write_trades
            && !write_fills
            && !write_raw_book_diffs
            && !write_order_statuses
            && !write_misc_events
            && write_user_clearinghouse_states.is_none();
    }
    true
}
fn main() {
    black_box(
        <MembersIter as Iterator>::next
            as fn(&mut MembersIter) -> Option<(&'static Address, &'static ())>,
    );
    let probe = black_box(startup as fn(&Scope, &Address) -> bool);
    black_box(build_set as fn() -> BTreeSet<Address>);

    let expected = build_set();
    assert_eq!(expected.len(), 5);
    let mut inputs = vec![[0; 20], [0xff; 20]];
    for k in ADDRESSES {
        inputs.push(k);
        for bit in 0..160 {
            let mut changed = k;
            changed[bit / 8] ^= 1 << (bit % 8);
            inputs.push(changed);
        }
    }
    let mut stdout = std::io::stdout().lock();
    for input in inputs {
        for mode in [1, 2] {
            for chain in 0..4 {
                let mut mask = 0u64;
                for flags in 0..64 {
                    let scope = Scope {
                        opaque_00: [0; 0x38],
                        mode,
                        opaque_39: [0; 0x27],
                        writes: std::array::from_fn(|i| flags & (1 << i) != 0),
                        opaque_65: [0; 13],
                        chain,
                        extra: (flags & 32 != 0).then(Vec::new),
                    };
                    let ok = probe(&scope, &input);
                    assert_eq!(
                        ok,
                        mode == 2 || chain != 3 || expected.contains(&input) || flags == 0
                    );
                    if ok {
                        mask |= 1 << flags;
                    }
                }
                // Little-endian 64-bit acceptance bitmap per setting.
                std::io::Write::write_all(&mut stdout, &mask.to_le_bytes()).unwrap();
            }
        }
    }
}
