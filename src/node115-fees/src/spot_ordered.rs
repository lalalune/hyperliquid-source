//! Ordered spot balances consumed by 0x3bf4e15 in node #115.

/// Forward cursor over a coherent immutable balance tree. Addresses are
/// snapshot identifiers, never host pointers. Invalid backing can panic.
pub struct OrderedBalances<'a> {
    resolve: &'a dyn Fn(u64) -> Option<&'a [u8]>,
    node: u64,
    height: u64,
    index: usize,
    remaining: usize,
}

fn word(node: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(node[offset..offset + 8].try_into().unwrap())
}

impl<'a> OrderedBalances<'a> {
    pub fn new(
        root: u64,
        height: u64,
        count: usize,
        resolve: &'a dyn Fn(u64) -> Option<&'a [u8]>,
    ) -> Self {
        Self {
            resolve,
            node: root,
            height,
            index: 0,
            remaining: if root == 0 { 0 } else { count },
        }
    }

    fn read(&self) -> &'a [u8] {
        assert_ne!(self.node, 0, "balance tree exhausted early");
        (self.resolve)(self.node).expect("missing balance node")
    }

    fn descend(&mut self) {
        while self.height != 0 {
            self.node = word(self.read(), 0x170);
            self.height -= 1;
        }
    }
}

impl Iterator for OrderedBalances<'_> {
    type Item = (u64, u64);

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        // Even a binary tree of height 64 cannot fit the row count.
        assert!(self.height < 64);
        self.descend();
        loop {
            let node = self.read();
            let len = u16::from_le_bytes([node[0x16a], node[0x16b]]) as usize;
            assert!(len <= 11);
            if self.index < len {
                let i = self.index;
                let pair = (word(node, 8 + 8 * i), word(node, 96 + 24 * i));
                if self.height == 0 {
                    self.index += 1;
                } else {
                    // Internal entries are balances too. Resume in the
                    // leftmost leaf of the child following the separator.
                    self.node = word(node, 0x178 + 8 * i);
                    self.height -= 1;
                    self.index = 0;
                    self.descend();
                }
                return Some(pair);
            }
            self.node = word(node, 0);
            self.index = u16::from_le_bytes([node[0x168], node[0x169]]) as usize;
            self.height += 1;
            assert!(self.height < 64, "invalid balance parent chain");
        }
    }
}
