//! Profile checks and normal ownership path in #115 0x44d7f10.
use crate::{profile_build::visit_releases, short, word};

/// The 32 bytes are the tree header followed by its epoch. Both arenas
/// must be well-formed, independently owned and live until release.
#[derive(Clone, Copy)]
pub struct ProfileSet<'a> {
    pub fields: &'a [u8; 32],
    pub arena: &'a [u8],
    pub base: u64,
}

struct Cursor<'a> {
    set: ProfileSet<'a>,
    address: u64,
    level: u64,
    index: usize,
}

impl<'a> Cursor<'a> {
    fn new(set: ProfileSet<'a>) -> Option<Self> {
        let address = word(set.fields, 0)?;
        let level = word(set.fields, 8)?;
        if address == 0 || level > 63 || level >= (set.arena.len() / 544) as u64 {
            return None;
        }
        let cursor = Self {
            set,
            address,
            level,
            index: 0,
        };
        if word(cursor.node()?, 0x210)? != 0 {
            return None;
        }
        Some(cursor)
    }

    fn node_at(&self, address: u64) -> Option<&'a [u8]> {
        let offset = usize::try_from(address.checked_sub(self.set.base)?).ok()?;
        self.set.arena.get(offset..)
    }

    fn node(&self) -> Option<&'a [u8]> {
        self.node_at(self.address)
    }

    fn next(&mut self) -> Option<&'a [u8]> {
        while self.level != 0 {
            let cur = self.node()?;
            let n = short(cur, 0x21a)?;
            if n > 11 || self.index > n {
                return None;
            }
            let child = word(cur, 0x220 + self.index * 8)?;
            if child == 0 {
                return None;
            }
            let child_node = self.node_at(child)?;
            if word(child_node, 0x210)? != self.address || short(child_node, 0x218)? != self.index {
                return None;
            }
            self.address = child;
            self.level -= 1;
            self.index = 0;
        }
        loop {
            let node = self.node()?;
            let n = short(node, 0x21a)?;
            if n > 11 || self.index > n {
                return None;
            }
            if self.index < n {
                let start = self.index * 48;
                self.index += 1;
                return node.get(start..start + 48);
            }
            if self.level >= word(self.set.fields, 8)? {
                return None;
            }
            self.address = word(node, 0x210)?;
            self.index = short(node, 0x218)?;
            self.level += 1;
        }
    }
}

impl ProfileSet<'_> {
    /// Ordered profile equality at 0x392b930. Epoch is checked separately.
    pub fn same_profiles(self, other: Self) -> Option<bool> {
        let count = word(self.fields, 16)?;
        if count != word(other.fields, 16)? {
            return Some(false);
        }
        if count != 0 {
            let mut a = Cursor::new(self)?;
            let mut b = Cursor::new(other)?;
            for _ in 0..count {
                if a.next()? != b.next()? {
                    return Some(false);
                }
            }
        }
        Some(true)
    }

    fn release(self, sink: &mut impl FnMut(u64, usize)) -> Option<()> {
        visit_releases(
            self.fields[..24].try_into().ok()?,
            self.arena,
            self.base,
            sink,
        )
    }
}

/// Consume a write_profiles output after the two earlier checks succeeded.
/// Returns the status word only. The first callback models 0x3f0e920
/// with the supplied epoch and prefixed 32-byte value. The second models
/// the notification at 0x368a570 on the ordinary logging-disabled path.
/// Release events refer only to profile nodes, excluding callback storage.
pub fn consume_profiles(
    candidate: ProfileSet<'_>,
    result: &[u8; 40],
    workspace: (&[u8], u64),
    active: &mut u64,
    value: &[u8; 32],
    submit: impl FnOnce(u64, &[u8; 33]) -> u64,
    notify: impl FnOnce(u64),
    mut release: impl FnMut(u64, usize),
) -> Option<u16> {
    let mut status = short(result, 0)? as u16;
    if status == 418 {
        let built = ProfileSet {
            fields: result[8..].try_into().ok()?,
            arena: workspace.0,
            base: workspace.1,
        };
        let equal = candidate.same_profiles(built)?;
        let epoch = word(candidate.fields, 24)?;
        let returned = word(built.fields, 24)?;
        built.release(&mut release)?;
        if !equal || epoch != returned {
            status = 55;
        } else if epoch > *active {
            let mut payload = [1; 33];
            payload[1..].copy_from_slice(value);
            if submit(epoch, &payload) == 1 {
                *active = epoch;
                notify(epoch);
            }
        }
    }
    candidate.release(&mut release)?;
    Some(status)
}
