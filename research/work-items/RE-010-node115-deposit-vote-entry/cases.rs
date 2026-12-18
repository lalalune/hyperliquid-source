// Test doubles only. Each records the handoff in synthetic state.
use super::*;

fn fixture() -> State {
    let mut keys = [0; 12];
    keys[0] = 8;
    keys[11] = 17;
    State {
        p0: [0; 0x60],
        now: Time([10, 20, 30]),
        p1: [0; 0xb34 + LONGER],
        votes: [0; 0x43],
        validators: BTreeSet::from([[9; 20]]),
        p2: [0; 0x3138],
        keys,
    }
}

pub(super) unsafe fn lookup(keys: &Keys, caller: &User, epoch: u64) -> Result<[u8; 32], Error> {
    assert_eq!((keys[0], epoch), (8, 17));
    if caller == &[3; 20] {
        return Err(Error::NotValidator);
    }
    assert_eq!(*caller, [4; 20]);
    Ok(std::array::from_fn(|i| i as u8))
}

pub(super) unsafe fn add(
    votes: &mut Votes,
    v: &Vote,
    signer: &Signer,
    keys: &Keys,
    validators: &&BTreeSet<User>,
    now: Time,
) -> Result<Option<(Entry, Tail)>, Error> {
    assert_eq!(signer.hash, Some(std::array::from_fn(|i| i as u8)));
    assert!(signer.user.is_none());
    assert_eq!(keys[11], 17);
    assert_eq!(now.0, [10, 20, 30]);
    assert!(validators.contains(&[9; 20]));
    votes[0] += 1;
    match v[0] {
        0 => Err(Error::Last),
        1 => Ok(None),
        _ => Ok(Some((
            Entry {
                words: [v[0]; 7],
                kind: Kind::F,
                rest: [11; 7],
            },
            [13; 32],
        ))),
    }
}

pub(super) fn finish(s: &mut State, entry: Entry, tail: Tail, now: &Time) {
    assert_eq!(s.votes[0], 1);
    assert_eq!(entry.words, [2; 7]);
    assert!(matches!(entry.kind, Kind::F));
    assert_eq!(entry.rest, [11; 7]);
    assert_eq!(tail, [13; 32]);
    assert_eq!(now.0, [10, 20, 30]);
    s.votes[1] += 1;
}

#[test]
fn lookup_error() {
    let mut s = fixture();
    assert!(matches!(
        vote(&[2; 8], &[3; 20], &mut s),
        Err(Error::NotValidator)
    ));
    assert_eq!(&s.votes[..2], &[0, 0]);
}
#[test]
fn vote_error() {
    let mut s = fixture();
    assert!(matches!(vote(&[0; 8], &[4; 20], &mut s), Err(Error::Last)));
    assert_eq!(&s.votes[..2], &[1, 0]);
}
#[test]
fn pending_and_complete() {
    for i in [1, 2] {
        let mut s = fixture();
        assert!(!s.validators.contains(&[4; 20]));
        assert!(matches!(vote(&[i; 8], &[4; 20], &mut s), Ok(Resp::Done)));
        assert_eq!(&s.votes[..2], &[1, i - 1]);
    }
}
