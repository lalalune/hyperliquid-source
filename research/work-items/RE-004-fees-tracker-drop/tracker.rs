struct FeeTrial {
    b: [f64; 4],
    n: [f64; 4],
    e: chrono::NaiveDate,
}
struct UserFeeState {
    r: [f64; 4],
    b: f64,
    t: Option<FeeTrial>,
    s: f64,
}
struct UserTokenState {
    v: u64,
    u: u64,
    c: u64,
    r: u64,
    f: u64,
    t: u64,
}
struct FeeUserState {
    r: Option<User>,
    f: Option<UserFeeState>,
    m: L1Map<User, u64>,
    l: Option<chrono::NaiveDate>,
    t: L1Map<u64, UserTokenState>,
}
pub struct FeeTracker {
    schedule: FeeSchedule,
    unrewarded: std::collections::BTreeSet<User>,
    users: indexmap::IndexMap<User, FeeUserState>,
    referrers: L1Map<User, Referrer>,
    codes: L1Map<String, User>,
    period: u64,
    collected: i64,
    spot: u64,
    builders: L1Map<User, L1Map<u64, u64>>,
    disabled: bool,
}
#[no_mangle]
pub static TRACKER: unsafe fn(*mut FeeTracker) = std::ptr::drop_in_place::<FeeTracker>;
const _: () = {
    assert!(std::mem::size_of::<FeeUserState>() == 224);
    assert!(std::mem::offset_of!(FeeTracker, users) == 0xb0);
    assert!(std::mem::offset_of!(FeeTracker, referrers) == 0xf8);
    assert!(std::mem::offset_of!(FeeTracker, codes) == 0x118);
    assert!(std::mem::offset_of!(FeeTracker, builders) == 0x138);
    assert!(std::mem::offset_of!(FeeTracker, unrewarded) == 0x158);
};
#[inline(never)]
pub fn reclaim(m: std::collections::BTreeSet<User>) -> Option<User> {
    m.into_iter().next()
}
#[inline(never)]
pub fn quota(m: BTreeMap<User, Referrer>) -> u64 {
    m.into_values().map(|r| r.quota).max().unwrap_or(0)
}
#[inline(never)]
pub fn first_builder(m: BTreeMap<User, L1Map<u64, u64>>) -> Option<User> {
    m.into_keys().next()
}
#[inline(never)]
pub fn first_token(m: BTreeMap<u64, u64>) -> Option<u64> {
    m.into_values().next()
}
#[inline(never)]
pub fn take_codes(m: BTreeMap<String, User>) -> Vec<User> {
    m.into_values().collect()
}

#[test]
fn observed_allocation_sizes() {
    assert_eq!(std::mem::size_of::<(User, Referrer)>(), 104);
    assert_eq!(std::mem::size_of::<(User, L1Map<u64, u64>)>(), 56);
    assert_eq!(std::mem::size_of::<(User, FeeUserState, usize)>(), 256);
    assert_eq!(std::mem::size_of::<(String, User)>(), 48);
}

#[test]
fn drop_tracker_both_representations() {
    fn map<K: Ord, V>(tree: bool, k: K, v: V) -> L1Map<K, V> {
        L1Map(if tree {
            Store::Large(BTreeMap::from([(k, v)]))
        } else {
            Store::Small(VecDeque::from([(k, v)]))
        })
    }
    for tree in [false, true] {
        let key = [1; 20];
        let schedule = FeeSchedule {
            rates: [0.; 4],
            tiers: Tiers {
                vip: vec![],
                mm: vec![],
            },
            referral_discount: 0.,
            referrer_keep: 0.,
            destination: key,
            extra: map(tree, key, 1.0),
            stake: vec![],
            double: false,
        };
        let user = FeeUserState {
            r: Some(key),
            f: None,
            m: map(tree, key, 1),
            l: None,
            t: map(
                tree,
                0,
                UserTokenState {
                    v: 0,
                    u: 0,
                    c: 0,
                    r: 0,
                    f: 0,
                    t: 0,
                },
            ),
        };
        let referrer = Referrer {
            code: "fee".into(),
            left: 0,
            users: map(tree, key, chrono::NaiveDateTime::MIN),
            period: 1,
            quota: 2,
        };
        let tracker = FeeTracker {
            schedule,
            unrewarded: std::collections::BTreeSet::from([key]),
            users: indexmap::IndexMap::from([(key, user)]),
            referrers: map(tree, key, referrer),
            codes: map(tree, "fee".into(), key),
            period: 1,
            collected: 0,
            spot: 0,
            builders: map(tree, key, map(!tree, 1, 2)),
            disabled: false,
        };
        drop(std::hint::black_box(tracker));
    }
}
