//! Alternate branch of #115 0x2370ff0. A successful first producer
//! transfers the remaining traversal to the local iterator copy.
use asset::Assets;
use position_cursor::{advance, Nodes, State};
use response_batch::{collect_from, Batch, View};
use tier_binding::Snapshot;

#[derive(Debug, PartialEq)]
pub enum Stop {
    Cursor(position_cursor::Stop),
    Producer(response_batch::Stop),
}

impl From<response_batch::Stop> for Stop {
    fn from(stop: response_batch::Stop) -> Self {
        Self::Producer(stop)
    }
}

/// Input is the non-span variant. The state left in the original
/// buffer is observable here for comparison, not a reusable iterator.
pub fn collect_tree(
    input: &mut State,
    nodes: &Nodes,
    view: View<'_>,
    assets: &Assets<'_>,
    tiers: &Snapshot<'_>,
) -> Result<Batch, Stop> {
    let mut local = None;
    collect_from(
        |retained| {
            let cursor = if retained {
                local.get_or_insert_with(|| *input)
            } else {
                &mut *input
            };
            advance(cursor, nodes).map_err(Stop::Cursor)
        },
        view,
        assets,
        tiers,
    )
}
