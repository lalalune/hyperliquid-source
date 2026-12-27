// RE-010 #3924. Standalone Rust fixtures only. The caller, exchange and action
// are synthetic. No linked node code, no external market resolution or netting.
use std::cell::RefCell;

type Arguments = (User, BTreeSet<User>, BTreeSet<usize>);
thread_local! {
    static RECEIVED: RefCell<Option<Arguments>> = const { RefCell::new(None) };
}

fn net(
    ex: &mut Exchange,
    user: User,
    children: BTreeSet<User>,
    perps: BTreeSet<usize>,
) -> Result<(), Error> {
    let old = RECEIVED.replace(Some((user, children, perps)));
    assert!(old.is_none(), "called net more than once");
    if ex.spot[0] != 0 {
        return Err(Error::Nested(vec![vec![String::from("net")]]));
    }
    Ok(())
}

fn sample() -> Exchange {
    Exchange {
        before: [0; 0x90],
        spot: [0; 16],
        gap: [0; 0x7c0 - 0xa0 + if cfg!(recording) { 0xb70 } else { 0 }],
        dexes: vec![Dex::sample(None), Dex::sample(Some(String::from("named")))],
    }
}

fn request(assets: impl IntoIterator<Item = u32>, count: u32) -> Request {
    let children = (0..count)
        .map(|i| {
            let mut user = [0; 20];
            user[16..].copy_from_slice(&i.to_be_bytes());
            user
        })
        .collect();
    Request {
        assets: assets.into_iter().collect(),
        children,
    }
}

const USER: User = [0x36; 20];

#[test]
fn offsets_and_result_tags() {
    use std::mem::{align_of, offset_of, size_of};
    assert_eq!(size_of::<User>(), 20);
    assert_eq!(size_of::<Request>(), 48);
    assert_eq!(offset_of!(Request, assets), 24);
    assert_eq!(offset_of!(Exchange, spot), 0x90);
    let base = if cfg!(recording) { 0x1330 } else { 0x7c0 };
    assert_eq!(offset_of!(Exchange, dexes), base);
    assert_eq!(size_of::<Dex>(), 0x510);
    assert_eq!(offset_of!(Dex, name), 0x378);
    assert_eq!((size_of::<Error>(), align_of::<Error>()), (112, 16));
    assert_eq!(size_of::<Result<Reply, Error>>(), 128);
    // These two discriminants have explicit reprs. Read the first field only,
    // never the unspecified payload of the 0x174 case.
    let spot = Error::Spot(MaybeUninit::uninit());
    let done = Reply::Done;
    unsafe {
        assert_eq!(*std::ptr::from_ref(&spot).cast::<u16>(), 0x174);
        assert_eq!(*std::ptr::from_ref(&done).cast::<u8>(), 14);
    }
}

#[test]
fn empty_sets_still_forward_user() {
    let req = request([], 0);
    assert!(matches!(handle(&req, USER, &mut sample()), Ok(Reply::Done)));
    assert_eq!(
        RECEIVED.take(),
        Some((USER, BTreeSet::new(), BTreeSet::new()))
    );
}

#[test]
fn cloned_children_and_deduplicated_indices() {
    let req = request([8, 9, 9, 1, 9_999], 32);
    let mut ex = sample();
    ex.spot[1] = 1;
    assert!(matches!(handle(&req, USER, &mut ex), Ok(Reply::Done)));
    let (user, mut children, perps) = RECEIVED.take().unwrap();
    assert_eq!(user, USER);
    assert_eq!(perps, BTreeSet::from([1, 8, 9_999]));
    assert_eq!(children, req.children);
    children.clear();
    assert_eq!(req.children.len(), 32);
}

#[test]
fn both_limits_are_inclusive() {
    let req = request(0..10_000, 10_000);
    assert!(matches!(handle(&req, USER, &mut sample()), Ok(Reply::Done)));
    let (_, children, perps) = RECEIVED.take().unwrap();
    assert_eq!(children, req.children);
    assert_eq!(perps, (0..10_000).collect());
}

#[test]
fn first_limit_precedes_resolution_and_second_limit() {
    let req = request((0..10_000).chain([100_000]), 10_001);
    let result = handle(&req, USER, &mut sample());
    let assets = std::ptr::from_ref(&req.assets).cast();
    assert!(matches!(result, Err(Error::TooLarge(p)) if p == assets));
    assert!(RECEIVED.take().is_none());
}

#[test]
fn second_limit_follows_successful_resolution() {
    let req = request([0, 2], 10_001);
    let result = handle(&req, USER, &mut sample());
    let children = std::ptr::from_ref(&req.children).cast();
    assert!(matches!(result, Err(Error::TooLarge(p)) if p == children));
    assert!(RECEIVED.take().is_none());
}

#[test]
fn spot_rejection_first_or_after_an_index() {
    for ids in [vec![10_000], vec![8, 109_999], vec![100_000_000]] {
        let req = request(ids, 10_001);
        let result = handle(&req, USER, &mut sample());
        assert!(matches!(result, Err(Error::Spot(_))));
        assert!(RECEIVED.take().is_none());
    }
}

#[test]
fn dex_selection_uses_index_divided_by_ten_thousand() {
    let req = request([110_000], 0);
    let result = handle(&req, USER, &mut sample());
    assert!(matches!(result, Err(Error::Named(10_000))));
    assert!(RECEIVED.take().is_none());
}

#[test]
#[should_panic(expected = "UnknownDex")]
fn invalid_quotient_panics() {
    let _ = handle(&request([120_000], 1), USER, &mut sample());
}

#[test]
fn resolver_failure_propagates_before_child_limit() {
    let req = request([0, u32::MAX], 10_001);
    let result = handle(&req, USER, &mut sample());
    assert!(matches!(result, Err(Error::Strings(v)) if v == ["fixture"]));
    assert!(RECEIVED.take().is_none());
}

#[test]
fn net_failure_propagates_after_clone() {
    let req = request([0], 2);
    let mut ex = sample();
    ex.spot[0] = 1;
    let result = handle(&req, USER, &mut ex);
    assert!(matches!(result, Err(Error::Nested(v)) if v[0] == ["net"]));
    assert_eq!(RECEIVED.take().unwrap().1, req.children);
}
