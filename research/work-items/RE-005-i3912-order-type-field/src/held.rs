//! The buffered field writer of `OrderTypeWire` and its users.
use node115_alt_trading_action_serialize::types::{OrderTypeWire, Tif, Trigger};
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use std::hint::black_box;

/// Stand-in for the order. The field writer is reached through its address, so it stays a function of its own.
pub struct Held {
    t: OrderTypeWire,
    u: u32,
}

impl Serialize for Held {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut w = s.serialize_struct("Held", 2)?;
        let kind = black_box(
            <S::SerializeStruct as SerializeStruct>::serialize_field::<OrderTypeWire> as fn(&mut _, _, &_) -> _,
        );
        kind(&mut w, "t", &self.t)?;
        w.serialize_field("u", &self.u)?;
        w.end()
    }
}

/// `G` and `H` are other users of the writer of `Trigger`, which the target calls. `I` and `J` share the table of the
/// names of `Tif`: LLVM gives a table with one user another form, which the target does not have.
#[derive(Serialize)]
pub enum Users {
    E(Held),
    F(Held, u32),
    G(Trigger),
    H(Trigger, u32),
    I(Tif),
    J(Tif, u32),
}

/// An internally tagged enum buffers its variants as `Content`.
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum Tagged {
    A(Users),
    N { x: u32 },
}
