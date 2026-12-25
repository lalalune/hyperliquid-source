#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Kind {
    Deposit,
    B,
    C,
    D,
    E,
    F,
}
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Event {
    block: u64,
    rest: [u64; 6],
    kind: Kind,
}
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Report {
    amount: u64,
    user: [u8; 20],
}
#[repr(C)]
pub struct Vote {
    amount: u64,
    event: Event,
    user: [u8; 20],
}
#[repr(C)]
pub struct Bridge {
    prefix: [u64; 3],
    tracker: [u64; 41],
    finished: [u64; 4],
    other: [u64; 10],
    pruned: u64,
}
#[repr(u16)]
// Bound the error tag range and reserve space for the 96-byte success payload.
// Reserved and Other model layout only.
pub enum Error {
    Reserved = 0,
    Missing = 46,
    Pruned = 47,
    Wrong(u8, Kind) = 57,
    Large(u64) = 340,
    Other([u64; 12]) = 417,
}
type Outcome = Result<Option<(Event, Report)>, Error>;
extern "Rust" {
    fn tree(root: u64, height: u64, key: &Event) -> (u8, [u64; 3]);
    fn flat(map: &[u64; 4], key: &Event) -> Result<usize, usize>;
    fn known(tracker: &[u64; 41], event: Event, report: Report) -> bool;
    fn decide(
        tracker: &mut [u64; 41],
        event: &Event,
        report: Report,
        voter: usize,
        history: usize,
        members: usize,
    ) -> Option<(Event, Report)>;
}
#[no_mangle]
pub unsafe fn deposit(
    state: &mut Bridge,
    vote: Vote,
    voter: usize,
    history: usize,
    members: usize,
) -> Outcome {
    let amount = vote.amount;
    let key = vote.event;
    if amount >= 0x0ccc_cccc_cccc_cccc {
        return Err(Error::Large(amount));
    }

    if !matches!(key.kind, Kind::Deposit) {
        return Err(Error::Wrong(0, key.kind));
    }
    if key.block <= state.pruned {
        return Err(Error::Pruned);
    }
    let report = Report {
        amount,
        user: vote.user,
    };
    let m = &state.finished;
    let finished = if m[0] == 1 << 63 {
        m[1] != 0 && tree(m[1], m[2], &key).0 == 0
    } else {
        flat(m, &key).is_ok()
    };
    if finished {
        if !known(&state.tracker, vote.event, report) {
            return Err(Error::Missing);
        }
        decide(
            &mut state.tracker,
            &vote.event,
            report,
            voter,
            history,
            members,
        );
        Ok(None)
    } else {
        Ok(decide(
            &mut state.tracker,
            &vote.event,
            report,
            voter,
            history,
            members,
        ))
    }
}
