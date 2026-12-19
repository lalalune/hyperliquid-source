//! Parent/child links of a resting `normalTpsl` group in node #115.
//!
//! After the children of a `normalTpsl` group are placed, the order
//! consumers pass the parent's order id (placement payload `+0x38`), the
//! children's order ids and the user to a book function when payload byte
//! `+0x51` (the parent rests) is nonzero: `0x23dfa20` (perp) and `0x23df180`
//! (spot) from `0x2c28f20`, `0x58edb20` and `0x58ee320` from the timed
//! consumers `0x5561980` and `0x55650b0`. Evidence:
//! `research/work-items/RE-010-node115-tpsl-parent-link`.
//!
//! The book keeps an oid index of resting orders (an `IndexMap<u64, usize>`
//! into a slab of 0x110-byte entries) and, per user, the orders that are
//! not on the book (sorted `VecDeque` or `BTreeMap` levels). This model keeps
//! only what the link function reads and writes: which order an
//! `(user, oid)` pair resolves to, and each order's `parent` (record
//! `+0x10`/`+0x18`) and `children` (record `+0x30`).

/// A 20-byte user address.
pub type User = [u8; 20];

/// The link fields of one order record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrderLinks {
    pub oid: u64,
    /// `Option<u64>` at record `+0x10` (tag) and `+0x18` (oid).
    pub parent: Option<u64>,
    /// `Vec<u64>` at record `+0x30`.
    pub children: Vec<u64>,
}

impl OrderLinks {
    pub fn new(oid: u64) -> Self {
        Self {
            oid,
            ..Self::default()
        }
    }
}

/// The parts of a book that the link function reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkBook {
    /// Oid index of resting orders: oid to slab slot, in insertion order.
    pub index: Vec<(u64, usize)>,
    /// Slab of resting orders with their users; `None` is a vacant slot.
    pub slab: Vec<Option<(User, OrderLinks)>>,
    /// Orders that are not on the book, per user.
    pub off_book: Vec<(User, Vec<OrderLinks>)>,
}

impl LinkBook {
    /// The order an `(user, oid)` pair resolves to. An oid present in the
    /// index resolves only through the slab: a vacant slot, a slot past the
    /// slab's end or a slot of another user resolves to nothing, and the
    /// user's off-book orders are not searched. Only an oid absent from the
    /// index is looked up among the user's off-book orders.
    pub fn order_mut(&mut self, user: &User, oid: u64) -> Option<&mut OrderLinks> {
        if let Some(&(_, slot)) = self.index.iter().find(|(key, _)| *key == oid) {
            return match self.slab.get_mut(slot) {
                Some(Some((owner, order))) if owner == user => Some(order),
                _ => None,
            };
        }
        let (_, orders) = self.off_book.iter_mut().find(|(owner, _)| owner == user)?;
        orders.iter_mut().find(|order| order.oid == oid)
    }

    /// Link `children` to `parent`. When the parent resolves, each child id
    /// it does not list yet is appended to its `children`, in argument
    /// order, whether or not that child resolves. Then every child that
    /// resolves gets `parent`, replacing an earlier one. A parent listed as
    /// its own child is linked to itself. The argument vector is consumed.
    pub fn link_tpsl_children(&mut self, user: &User, parent: u64, children: Vec<u64>) {
        if let Some(order) = self.order_mut(user, parent) {
            for &child in &children {
                if !order.children.contains(&child) {
                    order.children.push(child);
                }
            }
        }
        for &child in &children {
            if let Some(order) = self.order_mut(user, child) {
                order.parent = Some(parent);
            }
        }
    }
}
