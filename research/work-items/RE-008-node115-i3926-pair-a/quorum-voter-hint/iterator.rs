// SPDX-License-Identifier: MIT
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = match self {
            Self::Small(ring) => ring.len(),
            Self::Large(tree) => tree.len(),
        };
        (remaining, Some(remaining))
    }
