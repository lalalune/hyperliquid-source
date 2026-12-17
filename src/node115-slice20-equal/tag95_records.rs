//! #115 0x4e55ff0. Addresses are offsets in a borrowed offline image.
//! Tree nodes carry parallel arrays, unlike the interleaved range records.

use super::tag95_headers::State;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Offline image or traversal bounds exceeded.
    Bounds,
    /// Target branches to the indirect call at the supplied VA.
    Call(u64),
}

fn load<const N: usize>(image: &[u8], offset: u64) -> Result<[u8; N], Fault> {
    image
        .get(offset as usize..)
        .and_then(|s| s.get(..N))
        .and_then(|s| s.try_into().ok())
        .ok_or(Fault::Bounds)
}

struct Record {
    key: u64,
    value: u64,
}

struct Cursor<'a> {
    image: &'a [u8],
    state: State,
    // Finite offline guard against cyclic parent links and invalid heights.
    budget: usize,
}

impl<'a> Cursor<'a> {
    fn new(image: &'a [u8], state: &State) -> Self {
        Self {
            image,
            state: *state,
            budget: image.len(),
        }
    }

    fn edge(&mut self, address: u64) -> Result<u64, Fault> {
        self.budget = self.budget.checked_sub(1).ok_or(Fault::Bounds)?;
        Ok(u64::from_le_bytes(load(self.image, address)?))
    }

    #[inline(always)]
    fn next(&mut self, missing_parent: u64, peek: bool) -> Result<Option<Record>, Fault> {
        let [
            kind,
            mut node,
            mut height,
            mut index,
            second_end,
            _,
            _,
            _,
            remaining,
        ] = self.state;
        if kind == 2 {
            if node == height {
                node = index;
                self.state[2] = second_end;
                self.state[4] = index;
                if node == second_end {
                    return Ok(None);
                }
            }
            if node == 0 {
                return Ok(None);
            }
            self.state[1] = node.wrapping_add(32);
            return Ok(Some(Record {
                key: node,
                value: node.wrapping_add(24),
            }));
        }
        if remaining == 0 {
            return Ok(None);
        }
        if kind != 1 {
            return Err(Fault::Call(0x4e56678));
        }
        if node == 0 {
            node = height;
            for _ in 0..index {
                node = self.edge(node.wrapping_add(0x140))?;
            }
            height = 0;
            index = 0;
        }
        while index >= u16::from_le_bytes(load(self.image, node.wrapping_add(0x13e))?) as u64 {
            let parent = self.edge(node)?;
            if parent == 0 {
                return Err(Fault::Call(missing_parent));
            }
            index = u16::from_le_bytes(load(self.image, node.wrapping_add(0x13c))?) as u64;
            height = height.wrapping_add(1);
            node = parent;
        }
        let item = Record {
            key: node.wrapping_add(0x60 + 20 * index),
            value: node.wrapping_add(8 + 8 * index),
        };
        if !peek {
            let mut child = node;
            let mut slot = index + 1;
            for _ in 0..height {
                child = self.edge(child.wrapping_add(0x140 + 8 * slot))?;
                slot = 0;
            }
            self.state[1] = child;
            self.state[2] = 0;
            self.state[3] = slot;
            self.state[8] -= 1;
        }
        Ok(Some(item))
    }
}

/// Compare the states passed by 0x4e079e0. Requires well-formed ranges
/// or trees, with nonzero offsets for live elements and tree nodes.
pub fn equal(image: &[u8], left: &State, right: &State) -> Result<bool, Fault> {
    let mut a = Cursor::new(image, left);
    let mut b = Cursor::new(image, right);
    while let Some(x) = a.next(0x4e5665a, false)? {
        let word = load::<8>(image, x.value)?;
        let Some(y) = b.next(0x4e56669, false)? else {
            return Ok(false);
        };
        if load::<20>(image, x.key)? != load::<20>(image, y.key)?
            || word != load::<8>(image, y.value)?
        {
            return Ok(false);
        }
    }
    if b.state[0] == 2 {
        return Ok(b.state[1] == b.state[2] && b.state[3] == b.state[4]);
    }
    Ok(b.next(0x4e56685, true)?.is_none())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_range_and_tree() {
        let mut bytes = [0; 512];
        let tree = [1, 0, 8, 0, 1, 0, 8, 0, 2];
        let range = [2, 432, 464, 400, 432, 0, 0, 0, u64::MAX];
        bytes[8 + 0x13e] = 2;
        bytes[432 + 20..432 + 24].fill(255);
        bytes[8 + 0x60 + 19] = 3;
        bytes[432 + 19] = 3;
        assert_eq!(equal(&bytes, &range, &tree), Ok(true));
        bytes[400 + 31] = 1;
        assert_eq!(equal(&bytes, &tree, &range), Ok(false));
        bytes[8 + 16 + 7] = 1;
        assert_eq!(equal(&bytes, &tree, &range), Ok(true));
    }

    #[test]
    fn exhaustion_distinguishes_peek() {
        let bytes = [0; 400];
        let tree = [1, 0, 8, 0, 1, 0, 8, 0, 1];
        let empty = [0; 9];
        assert_eq!(equal(&bytes, &tree, &empty), Err(Fault::Call(0x4e5665a)));
        assert_eq!(equal(&bytes, &empty, &tree), Err(Fault::Call(0x4e56685)));
    }
}
