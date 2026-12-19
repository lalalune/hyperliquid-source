//! Locus child 12 `vlt` at Locus +0xa18: descriptor 0x6479510, visitor
//! 0x3c64570, packet RE-009-i11359-compact-locus-vlt. The field is a
//! ring-or-tree Address map with 0xd0-byte rows (tree iterator 0x37c7f00)
//! whose 0xb8-byte value at +0x18 is the Vault record. Value visitor
//! 0x44e6290 writes thirteen children; every vault of the map appends to
//! the same thirteen destinations, so each leaf child is one stream.
use super::{Stream, address_sets, group, ring_maps};
use node115_abci::abci_hash::{ReductionNode, blake3_hash};
use std::collections::{BTreeMap, BTreeSet};

/// Offset of `vlt` from the Locus base (captures.tsv row 0.12).
pub(super) const VLT: usize = 0xa18;
/// Map rows: 20-byte Address key, Vault value at +0x18.
const ROW: usize = 0xd0;
/// Vault value offsets in the visit order of 0x44e6290.
const NAME: usize = 0x20; // 0  String, 0x141b610
const DESCRIPTION: usize = 0x38; // 1  String, 0x141b610
const CREATE_TIME: usize = 0x80; // 2  clock, 0x3d5e950
const VAULT_USER: usize = 0x8c; // 3  Address, 0x41f8050
const LEADER: usize = 0xa0; // 4  Address, 0x41f8050
const USER_STATES: usize = 0x50; // 5  follower map, 0x3c4f3b0
const COMMISSION: usize = 0x70; // 6  binary64, 0x1419900
const IS_CLOSED: usize = 0xb4; // 7  byte, 0x1419d40
const LOCKUP: usize = 0x78; // 8  binary64, 0x1603ec0 -> 0x1419900
const ALLOW_DEPOSITS: usize = 0xb5; // 9  byte, 0x1419d40
const RELATIONSHIP: usize = 0; // 10 enum, 0x44e9a00
const ALWAYS_CLOSE: usize = 0xb6; // 11 byte, 0x1419d40
const STATUS: usize = 0xb7; // 12 two-state enum, 0x43d1450
/// Follower map rows (0x3c4f3b0): Address key, 48-byte value at +0x18.
const FOLLOWER_ROW: usize = 0x48;
/// Relationship tag of the variant whose payload is an Address set at +8.
const PARENT: u64 = 2;

fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// A zero-sized field still creates its leaf (0x41d6980 writes nothing).
fn unit() -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(&[]))
}

/// 0x3c4f3b0 per vault, into one shared map node: [0] Address keys,
/// [1] values (0x44e79b0, four groups via 0x41ad9a0), [2] per-vault count.
struct Followers {
    keys: Stream,
    ownership: Stream,
    shares: Stream,
    ledger: Stream,
    entry: Stream,
    deposit: Stream,
    counts: Stream,
}

impl Followers {
    fn new() -> Self {
        Self {
            keys: Stream::new(),
            ownership: Stream::new(),
            shares: Stream::new(),
            ledger: Stream::new(),
            entry: Stream::new(),
            deposit: Stream::new(),
            counts: Stream::new(),
        }
    }

    fn map(&mut self, field: &[u8], allocations: &BTreeMap<u64, &[u8]>) -> Option<()> {
        ring_maps::entries(field, FOLLOWER_ROW, allocations, |key, value| {
            self.keys.append(key);
            self.ownership.append(&value[..8]);
            self.shares.append(&value[8..0x10]);
            self.ledger.append(&value[0x10..0x18]);
            self.entry.time(&value[0x18..0x24]);
            self.deposit.time(&value[0x24..0x30]);
            Some(())
        })?;
        self.counts.append(&field[24..32]);
        Some(())
    }

    fn finish(self) -> ReductionNode {
        let keys = self.keys.finish();
        // Value children exist only once some vault has a follower.
        let values = keys.is_some().then(|| {
            group([
                // +0 (0x44e78e0): binary64, then +8 (0x46f5490): qword, unit.
                Some(group([
                    self.ownership.finish(),
                    Some(group([self.shares.finish(), Some(unit())])),
                ])),
                // +0x10 (0x47126a0): qword, unit.
                Some(group([self.ledger.finish(), Some(unit())])),
                self.entry.finish(),
                self.deposit.finish(),
            ])
        });
        group([keys, values, self.counts.finish()])
    }
}

/// 0x44e9a00: tags 0 and 1 write only child 1 (LE64 tag). Tag 2 also
/// passes its Address set at +8 to 0x450ffc0 in child 0, which streams
/// members into its child 0 and set lengths into its child 1.
struct Relationship {
    members: Stream,
    counts: Stream,
    parents: bool,
    tags: Stream,
    visited: BTreeSet<u64>,
}

impl Relationship {
    fn add(&mut self, value: &[u8], allocations: &BTreeMap<u64, &[u8]>) -> Option<()> {
        let tag = word(value, RELATIONSHIP);
        // Local admission: a Rust tag is 0, 1 or 2.
        if tag > PARENT {
            return None;
        }
        if tag == PARENT {
            let set = &value[RELATIONSHIP + 8..RELATIONSHIP + 32];
            address_sets::append_members(set, allocations, &mut self.visited, &mut self.members)?;
            self.counts.append(&set[16..24]);
            self.parents = true;
        }
        self.tags.word(tag);
        Some(())
    }

    fn finish(self) -> ReductionNode {
        let set = self
            .parents
            .then(|| group([self.members.finish(), self.counts.finish()]));
        group([set, self.tags.finish()])
    }
}

/// The thirteen shared destinations of 0x44e6290.
struct Vaults {
    name: Stream,
    description: Stream,
    create_time: Stream,
    vault_user: Stream,
    leader: Stream,
    followers: Followers,
    commission: Stream,
    is_closed: Stream,
    lockup: Stream,
    allow_deposits: Stream,
    relationship: Relationship,
    always_close: Stream,
    status: Stream,
}

/// 0x141b610 -> 0x141a8c0: LE64 byte length, then that many bytes from
/// the buffer at +8. Local admission: a nonempty buffer must be supplied
/// and be UTF-8.
fn string(stream: &mut Stream, s: &[u8], allocations: &BTreeMap<u64, &[u8]>) -> Option<()> {
    let len = usize::try_from(word(s, 16)).ok()?;
    stream.append(&s[16..24]);
    if len != 0 {
        let id = word(s, 8);
        if id == 0 {
            return None;
        }
        let bytes = allocations.get(&id)?.get(..len)?;
        std::str::from_utf8(bytes).ok()?;
        stream.append(bytes);
    }
    Some(())
}

/// 0x1419d40 appends the stored byte. Local admission: a bool is 0 or 1.
fn flag(stream: &mut Stream, value: &[u8], at: usize) -> Option<()> {
    if value[at] > 1 {
        return None;
    }
    stream.append(&value[at..at + 1]);
    Some(())
}

impl Vaults {
    fn new() -> Self {
        Self {
            name: Stream::new(),
            description: Stream::new(),
            create_time: Stream::new(),
            vault_user: Stream::new(),
            leader: Stream::new(),
            followers: Followers::new(),
            commission: Stream::new(),
            is_closed: Stream::new(),
            lockup: Stream::new(),
            allow_deposits: Stream::new(),
            relationship: Relationship {
                members: Stream::new(),
                counts: Stream::new(),
                parents: false,
                tags: Stream::new(),
                visited: BTreeSet::new(),
            },
            always_close: Stream::new(),
            status: Stream::new(),
        }
    }

    fn vault(&mut self, v: &[u8], allocations: &BTreeMap<u64, &[u8]>) -> Option<()> {
        string(&mut self.name, &v[NAME..NAME + 24], allocations)?;
        string(
            &mut self.description,
            &v[DESCRIPTION..DESCRIPTION + 24],
            allocations,
        )?;
        self.create_time.time(&v[CREATE_TIME..CREATE_TIME + 12]);
        self.vault_user.append(&v[VAULT_USER..VAULT_USER + 20]);
        self.leader.append(&v[LEADER..LEADER + 20]);
        self.followers
            .map(&v[USER_STATES..USER_STATES + 32], allocations)?;
        self.commission.append(&v[COMMISSION..COMMISSION + 8]);
        flag(&mut self.is_closed, v, IS_CLOSED)?;
        self.lockup.append(&v[LOCKUP..LOCKUP + 8]);
        flag(&mut self.allow_deposits, v, ALLOW_DEPOSITS)?;
        self.relationship.add(v, allocations)?;
        flag(&mut self.always_close, v, ALWAYS_CLOSE)?;
        // 0x43d1450 writes LE64 1 for a stored byte 1 and 0 otherwise.
        // Local admission: the byte is 0 or 1.
        if v[STATUS] > 1 {
            return None;
        }
        self.status.word(u64::from(v[STATUS]));
        Some(())
    }

    fn finish(self) -> ReductionNode {
        group([
            self.name.finish(),
            self.description.finish(),
            self.create_time.finish(),
            self.vault_user.finish(),
            self.leader.finish(),
            Some(self.followers.finish()),
            self.commission.finish(),
            self.is_closed.finish(),
            self.lockup.finish(),
            self.allow_deposits.finish(),
            Some(self.relationship.finish()),
            self.always_close.finish(),
            // Constructor 0x43d1400 makes a one-child branch.
            Some(group([self.status.finish()])),
        ])
    }
}

/// The `vlt` child: [0] Address stream, [1] the thirteen Vault columns
/// (absent for an empty map), [2] vault count.
pub(super) fn subtree(field: &[u8], allocations: &BTreeMap<u64, &[u8]>) -> Option<ReductionNode> {
    let row = ring_maps::project(12, field, ROW, allocations, |values| {
        let mut vaults = Vaults::new();
        for value in values {
            vaults.vault(value, allocations)?;
        }
        Some(vaults.finish())
    })?;
    Some(row.value)
}
