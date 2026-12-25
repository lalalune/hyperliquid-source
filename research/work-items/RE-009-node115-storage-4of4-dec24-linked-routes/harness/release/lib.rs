//! The release of a route, 0x2ddea30 to 0x5b27940: table, writer, pending rows. The drop follows the declaration, but the
//! router stores the rows first, so these are two declarations here.
use db_routes::db_hub::{Table, Tree};
use base_liner::daily_liner::DailyLiner;

/// A variant without data on either side of the open stream, see RE-009-i3910-route-release-shape.
pub enum Writer {
    Disabled,
    Daily(DailyLiner),
    Pending,
}

pub struct Released<const N: usize> {
    pub table: Table,
    pub writer: Writer,
    pub pending: Option<Tree<N>>,
}

pub mod users;
