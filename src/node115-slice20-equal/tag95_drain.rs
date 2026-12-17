//! One destructive iterator step at #115 0x51dcbd0, projected onto
//! an immutable offset image and a release observer. No target calls.
use super::{tag95_headers::State, tag95_records::Fault};

struct Path<'a> {
    image: &'a [u8],
    fuel: usize,
}

impl Path<'_> {
    fn read<const N: usize>(&self, node: u64, delta: u64) -> Result<[u8; N], Fault> {
        let address = node.checked_add(delta).ok_or(Fault::Bounds)?;
        self.image
            .get(address as usize..)
            .and_then(|s| s.get(..N))
            .and_then(|s| s.try_into().ok())
            .ok_or(Fault::Bounds)
    }

    fn link(&mut self, node: u64, delta: u64) -> Result<u64, Fault> {
        self.fuel = self.fuel.checked_sub(1).ok_or(Fault::Bounds)?;
        Ok(u64::from_le_bytes(self.read(node, delta)?))
    }

    fn first(&mut self, mut base: u64, height: u64) -> Result<u64, Fault> {
        for _ in 0..height {
            base = self.link(base, 320)?;
        }
        Ok(base)
    }
}

/// Observe (node, size) in call order. The third release argument is zero.
/// On exhaustion only output[0] is defined. Preserve partial writes and
/// releases before target error calls. Bounds is an offline guard.
#[inline(never)]
pub fn step(
    image: &[u8],
    state: &mut State,
    output: &mut [u64; 3],
    release: &mut dyn FnMut(u64, u64),
) -> Result<(), Fault> {
    let mut path = Path {
        image,
        fuel: image.len(),
    };
    let done = state[8] == 0;
    if done {
        if core::mem::take(&mut state[0]) != 1 {
            output[0] = 0;
            return Ok(());
        }
    } else {
        state[8] -= 1;
        if state[0] as u32 != 1 {
            return Err(Fault::Call(0x51dcf72));
        }
    }

    let (mut node, mut level, mut slot) = (state[1], state[2], state[3]);
    if node == 0 {
        node = path.first(level, slot)?;
        level = 0;
        slot = 0;
        if !done {
            state[..4].copy_from_slice(&[1, node, 0, 0]);
        }
    }
    loop {
        if !done && slot < u16::from_le_bytes(path.read(node, 318)?) as u64 {
            let (next, index) = if level == 0 {
                (node, slot + 1)
            } else {
                let right = path.link(node, 328 + slot * 8)?;
                (path.first(right, level - 1)?, 0)
            };
            *output = [node, level, slot];
            state[1..4].copy_from_slice(&[next, 0, index]);
            return Ok(());
        }
        let parent = path.link(node, 0)?;
        if !done && parent != 0 {
            slot = u16::from_le_bytes(path.read(node, 316)?) as u64;
        }
        release(node, if level == 0 { 320 } else { 416 });
        if parent == 0 {
            if done {
                output[0] = 0;
                return Ok(());
            }
            return Err(Fault::Call(0x51dcf63));
        }
        node = parent;
        level = level.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_links_are_bounded() {
        let mut image = [0; 32];
        image[8..16].copy_from_slice(&8u64.to_le_bytes());
        for base in [8, u64::MAX] {
            let mut state = [1, base, 0, 0, 1, 2, 3, 4, 0];
            assert_eq!(
                step(&image, &mut state, &mut [0; 3], &mut |_, _| {}),
                Err(Fault::Bounds)
            );
        }
    }

    #[test]
    fn short_tree_releases_before_fault() {
        let mut state = [1, 0, 8, 0, 1, 0, 8, 0, 1];
        let mut output = [9; 3];
        let mut effect = None;
        assert_eq!(
            step(&[0; 328], &mut state, &mut output, &mut |a, b| effect =
                Some((a, b))),
            Err(Fault::Call(0x51dcf63))
        );
        assert_eq!(effect, Some((8, 320)));
        assert_eq!(state, [1, 8, 0, 0, 1, 0, 8, 0, 0]);
        assert_eq!(output, [9; 3]);
    }
}
