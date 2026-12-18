        #[inline]
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                Iter::Small(ring) => ring.size_hint(),
                Iter::Large(tree) => tree.size_hint(),
            }
        }
