//! `s_*` are compared; `r_*` are the reads they call, registered elsewhere.
use crate::{lock::*, model::*};
use std::{hint::black_box, sync::Arc};

type Shared = Arc<Lock<State>>;

#[inline(never)]
fn r_4fbd920(l: &Lock<State>, site: &Site) -> bool {
    l.compute_read(|g| g.is_some(), site)
}
#[inline(never)]
fn r_4fc7f80(l: &Lock<State>, site: &Site) -> State {
    l.compute_read(|g| *g, site)
}

/// Placement only: generic functions of an impl for `LocalKey` share the codegen unit of `LocalKey::with`, which
/// must fold into its caller as in the node.
pub type Unit = std::thread::LocalKey<()>;
pub trait Placed {
    fn s_4fb98f0<const N: usize>(shared: &Shared) -> bool;
    fn s_4fba2f0<const N: usize>(shared: &Shared) -> State;
}
pub fn keep() {
    black_box((Unit::s_4fb98f0::<0> as *const (), Unit::s_4fba2f0::<0> as *const ()));
}

// The two calls below must sit on lines 121 and 127: the scope stores its call site.


























































































impl Placed for Unit {
    #[inline(never)]
    fn s_4fb98f0<const N: usize>(shared: &Shared) -> bool {
        shared.scoped("ClientBlock::hash_quorum", r_4fbd920)
    }

    #[inline(never)]
    fn s_4fba2f0<const N: usize>(shared: &Shared) -> State {

        shared.scoped("ClientBlock::compute_abci_greeting", r_4fc7f80)
    }
}
