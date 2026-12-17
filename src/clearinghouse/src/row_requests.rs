//! Node #115 batch of per-row clearinghouse requests.
//!
//! Compiles to 0x2705070, 0x5866890 and 0x5866aa0. The panic Location
//! there is `l1/src/clearinghouse/cl_trait.rs:720:28`. Field meanings
//! that the three bodies do not establish are left as numbered words.

use crate::asset_mark::Error;

const ASSETS_PER_DEX: u64 = 10_000;

pub type Address = [u8; 20];

/// A 0x18-byte tagged value. These bodies only build tag 2.
pub enum Kind {
    Tag0(u64, u64),
    Tag1(u64, u64),
    Tag2,
}

/// The call passes tag 0 with the quotient of the row's asset.
pub enum Scope {
    Dex(u64),
    Other(u64),
}

/// Only its tag's size and position ahead of the asset are established.
pub struct Order {
    pub kind: Kind,
    pub words: [u64; 2],
    pub asset: u64,
    pub rest: [u64; 3],
}

/// Where a request came from. The rows carry the second word of their id.
pub enum Origin {
    Owned(Vec<u64>, [u64; 9]),
    Absent,
    Id(u64),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Id(pub u64, pub u64);

/// The guards compare its tag with 0x1a2, outside the known error kinds.
pub type Reply = Result<(), Error>;

pub struct Row {
    pub order: Order,
    pub id: Id,
    pub user: Address,
}

pub struct Outcome {
    pub user: Address,
    pub reply: Reply,
    pub id: Id,
}

/// The operations each clearinghouse owner supplies.
pub trait Clearinghouses: Sized {
    /// The reply to send instead of running an operation, if any.
    #[track_caller]
    fn refusal(&mut self, user: &Address, scope: Scope, kind: &Kind) -> Option<Reply>;

    fn request(&mut self, asset: &u64, order: Order, user: &Address, origin: Origin) -> Reply;
}

mod guard {
    use super::{Address, Clearinghouses, Kind, Reply, Scope};

    /// Runs the operation unless the owner refuses it.
    ///
    /// Stands for 0x2c3c2b0, 0x558fe10 and 0x558ee20, whose own checks and
    /// counters are not reconstructed. They pass the operation's reply on.
    #[track_caller]
    #[inline(never)]
    pub(super) fn guarded<C: Clearinghouses, F: FnOnce(&mut C) -> Reply>(
        clearinghouses: &mut C,
        user: Address,
        scope: Scope,
        kind: &Kind,
        operation: F,
    ) -> Reply {
        match clearinghouses.refusal(&user, scope, kind) {
            Some(reply) => reply,
            None => operation(clearinghouses),
        }
    }
}

fn request<C: Clearinghouses>(
    clearinghouses: &mut C,
    order: Order,
    id: u64,
    user: Address,
) -> Reply {
    let asset = order.asset;
    let origin = Origin::Id(id);
    let dex = asset / ASSETS_PER_DEX;
    let kind = Kind::Tag2;
    guard::guarded(
        clearinghouses,
        user,
        Scope::Dex(dex),
        &kind,
        |clearinghouses| clearinghouses.request(&asset, order, &user, origin),
    )
}

/// One outcome per row, in order. A refused row does not stop the batch.
pub fn request_rows<C: Clearinghouses>(clearinghouses: &mut C, rows: Vec<Row>) -> Vec<Outcome> {
    rows.into_iter()
        .map(|Row { order, id, user }| Outcome {
            reply: request(clearinghouses, order, id.1, user),
            id,
            user,
        })
        .collect()
}

const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<Reply>() == 0x70 && align_of::<Reply>() == 16);
    assert!(size_of::<Kind>() == 0x18 && size_of::<Origin>() == 0x60);
    assert!(offset_of!(Order, asset) == 0x28);
    assert!(size_of::<Row>() == 0x70 && offset_of!(Row, order) == 0);
    assert!(offset_of!(Row, id) == 0x48 && offset_of!(Row, user) == 0x58);
    assert!(size_of::<Outcome>() == 0xa0 && offset_of!(Outcome, reply) == 0);
    assert!(offset_of!(Outcome, id) == 0x70 && offset_of!(Outcome, user) == 0x80);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Log {
        refuse: Option<Address>,
        guards: Vec<(Address, u64)>,
        requests: Vec<(u64, Address, u64)>,
    }

    impl Clearinghouses for Log {
        fn refusal(&mut self, user: &Address, scope: Scope, kind: &Kind) -> Option<Reply> {
            let Scope::Dex(dex) = scope else {
                panic!("scope")
            };
            assert!(matches!(kind, Kind::Tag2));
            self.guards.push((*user, dex));
            (self.refuse == Some(*user)).then(|| Err(Error::Text3e("refused".into())))
        }

        fn request(&mut self, asset: &u64, order: Order, user: &Address, origin: Origin) -> Reply {
            let Origin::Id(id) = origin else {
                panic!("origin")
            };
            assert_eq!(*asset, order.asset);
            self.requests.push((*asset, *user, id));
            Err(Error::Text52(format!("{id}")))
        }
    }

    fn row(asset: u64, id: u64, user: u8) -> Row {
        Row {
            order: Order {
                kind: Kind::Tag0(1, 2),
                words: [3, 4],
                asset,
                rest: [5, 6, 7],
            },
            id: Id(90, id),
            user: [user; 20],
        }
    }

    #[test]
    fn rows_keep_their_order_and_select_their_own_dex() {
        let mut log = Log::default();
        let rows = vec![row(9_999, 11, 1), row(10_000, 12, 2), row(25_000, 13, 3)];
        let out = request_rows(&mut log, rows);
        assert_eq!(log.guards, [([1; 20], 0), ([2; 20], 1), ([3; 20], 2)]);
        assert_eq!(
            log.requests,
            [
                (9_999, [1; 20], 11),
                (10_000, [2; 20], 12),
                (25_000, [3; 20], 13)
            ]
        );
        for (i, o) in out.iter().enumerate() {
            let n = i as u8 + 1;
            let id = 10 + u64::from(n);
            assert!(matches!(&o.reply, Err(Error::Text52(text)) if *text == id.to_string()));
            assert_eq!((o.id, o.user), (Id(90, id), [n; 20]));
        }
    }

    #[test]
    fn a_refused_row_is_reported_and_later_rows_still_run() {
        let mut log = Log {
            refuse: Some([1; 20]),
            ..Log::default()
        };
        let out = request_rows(&mut log, vec![row(0, 1, 1), row(0, 2, 2)]);
        assert!(matches!(&out[0].reply, Err(Error::Text3e(text)) if text == "refused"));
        assert_eq!((out[0].id, out[0].user), (Id(90, 1), [1; 20]));
        assert_eq!(log.requests, [(0, [2; 20], 2)]);
        assert!(request_rows(&mut log, vec![]).is_empty());
    }
}
