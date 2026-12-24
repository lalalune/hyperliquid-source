//! Stand-in types of the vote and its claim. Names are ours; sizes, offsets and tags come from the target.
use vote_tracker::{Address, L1Map};

/// Claim tag: 134 values in one word. The next two read "no agreed claim" (0x86) and "no vote" (0x87).
#[allow(dead_code)]
#[repr(u64)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    K0, K1, K2, K3, K4, K5, K6, K7, K8, K9, K10, K11, K12, K13, K14, K15, K16, K17, K18, K19, K20, K21,
    K22, K23, K24, K25, K26, K27, K28, K29, K30, K31, K32, K33, K34, K35, K36, K37, K38, K39, K40, K41,
    K42, K43, K44, K45, K46, K47, K48, K49, K50, K51, K52, K53, K54, K55, K56, K57, K58, K59, K60, K61,
    K62, K63, K64, K65, K66, K67, K68, K69, K70, K71, K72, K73, K74, K75, K76, K77, K78, K79, K80, K81,
    K82, K83, K84, K85, K86, K87, K88, K89, K90, K91, K92, K93, K94, K95, K96, K97, K98, K99, K100,
    K101, K102, K103, K104, K105, K106, K107, K108, K109, K110, K111, K112, K113, K114, K115, K116,
    K117, K118, K119, K120, K121, K122, K123, K124, K125, K126, K127, K128, K129, K130, K131, K132,
    K133,
}

/// 240-byte claim. The target orders it with an out-of-line function (0x4d3bbe0).
#[repr(C)]
pub struct Claim {
    pub kind: Kind,
    /// Stands in for the heap parts of the real variants.
    pub release: Option<fn(&mut [u64; 28])>,
    pub body: [u64; 28],
}
impl Ord for Claim {
    #[inline(never)]
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        self.kind.cmp(&o.kind).then_with(|| self.body.cmp(&o.body))
    }
}
impl PartialOrd for Claim {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl PartialEq for Claim {
    fn eq(&self, o: &Self) -> bool {
        self.cmp(o).is_eq()
    }
}
impl Eq for Claim {}
impl Drop for Claim {
    /// Out of line in the target (0x53dbda0).
    #[inline(never)]
    fn drop(&mut self) {
        if let Some(release) = self.release {
            release(&mut self.body)
        }
    }
}

/// Key of the only event: no bytes, but passed by address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Event;

#[repr(C)]
pub struct Voters {
    pub info: [u64; 4],
    pub users: L1Map<Address, ()>,
}

#[repr(C)]
pub struct Votes {
    /// Ok while the event has one agreed claim.
    pub agreed: Result<Claim, ()>,
    pub by_claim: L1Map<Claim, Voters>,
}

#[repr(C)]
pub struct VoteTracker {
    pub head: [u64; 3],
    pub votes: L1Map<Event, Votes>,
}
