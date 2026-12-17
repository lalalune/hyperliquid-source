//! Stable, initialized snapshots of the registry read by #115 at 0x154ad81.
use crate::WithdrawalTracker;
use core::cmp::Ordering;

/// Addresses are opaque labels for detached node images. The root and
/// height correspond to the words at 0x64f0110 and 0x64f0118.
pub struct ContractRegistry<F> {
    pub root: u64,
    pub height: u64,
    pub resolve: F,
}

fn word(node: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(node.get(at..at + 8)?.try_into().ok()?))
}

struct Layout {
    count: usize,
    children: usize,
}

const NETWORK: Layout = Layout {
    count: 0x112,
    children: 0x120,
};
const CONTRACT: Layout = Layout {
    count: 0x196,
    children: 0x1a0,
};

impl<'a, F: Fn(u64) -> Option<&'a [u8]>> ContractRegistry<F> {
    fn find(
        &self,
        mut root: u64,
        mut height: u64,
        layout: Layout,
        compare: impl Fn(&[u8], usize) -> Option<Ordering>,
    ) -> Result<Option<(&'a [u8], usize)>, ()> {
        if root == 0 {
            return Ok(None);
        }
        // Even minimum occupancy would exceed the address space beyond this.
        if height > 63 {
            return Err(());
        }
        loop {
            let node = (self.resolve)(root).ok_or(())?;
            let count = node.get(layout.count..layout.count + 2).ok_or(())?;
            let count = u16::from_le_bytes([count[0], count[1]]) as usize;
            if count > 11 {
                return Err(());
            }
            let mut edge = 0;
            while edge < count {
                match compare(node, edge).ok_or(())? {
                    Ordering::Equal => return Ok(Some((node, edge))),
                    Ordering::Less => break,
                    Ordering::Greater => edge += 1,
                }
            }
            if height == 0 {
                return Ok(None);
            }
            root = word(node, layout.children + edge * 8)
                .filter(|v| *v != 0)
                .ok_or(())?;
            height -= 1;
        }
    }

    /// Write the 21-byte lookup reply for the same modes as withdrawal_contract.
    /// A miss writes only the tag. None indicates an unreadable path or a
    /// rejected count/height and leaves out unchanged. Assumes sorted unique
    /// keys and a stable resolver. No locking or native pointer access.
    pub fn withdrawal_reply(&self, mode: u8, out: &mut [u8; 21]) -> Option<()> {
        let (network, key) = WithdrawalTracker::contract_key(mode);
        self.lookup(network, key, out)
    }

    /// Raw lookup at the CL and RDX:RSI boundary, before caller unwrap.
    pub fn lookup(&self, network: u8, key: u128, out: &mut [u8; 21]) -> Option<()> {
        let outer = self
            .find(self.root, self.height, NETWORK, |node, i| {
                Some(network.cmp(node.get(0x114 + i)?))
            })
            .ok()?;
        let Some((node, i)) = outer else {
            out[0] = 0;
            return Some(());
        };
        let inner = word(node, 8 + 24 * i)?;
        let height = if inner == 0 {
            0
        } else {
            word(node, 16 + 24 * i)?
        };
        let hit = self
            .find(inner, height, CONTRACT, |node, i| {
                let bytes = node.get(16 * i..16 * (i + 1))?;
                Some(key.cmp(&u128::from_le_bytes(bytes.try_into().ok()?)))
            })
            .ok()?;
        if let Some((node, i)) = hit {
            let at = 0xb8 + 20 * i;
            out[1..].copy_from_slice(node.get(at..at + 20)?);
        }
        out[0] = u8::from(hit.is_some());
        Some(())
    }
}
