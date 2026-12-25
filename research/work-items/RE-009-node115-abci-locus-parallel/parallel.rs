// RE-009 #3923. Static compiler probe for the Locus capture group.
mod layout;
mod nested;
mod root_dispatch;
mod snapshot_root;

use layout::Sink;
use nested::*;
use rayon::prelude::*;
use root_dispatch::{RootInput, VisitError as Error, visit_group};
use snapshot_root::SnapshotRoot;
type Node = SnapshotRoot<Sink>;
type Status = Result<(), Error>;
type Part<'a> = &'a [&'a dyn RootInput<Sink>];

#[inline]
fn serial<const N: usize>(out: &mut Node, parts: [Part; N]) -> Status {
    let Node::Children(slots) = out else {
        return Err(Error::Leaf);
    };
    let slots: &mut [Option<Node>; N] =
        slots.as_mut_slice().try_into().map_err(|_| Error::Count)?;
    slots.iter_mut().zip(parts).try_for_each(|(slot, part)| {
        visit_group(slot, part)?;
        Ok(())
    })
}

fn consume((slot, part): (&mut Option<Node>, Part)) -> Status {
    visit_group(slot, part)
}

#[inline]
fn parallel<const N: usize>(out: &mut Node, parts: [Part; N]) -> Status {
    let Node::Children(slots) = out else {
        return Err(Error::Leaf);
    };
    let slots: &mut [Option<Node>; N] =
        slots.as_mut_slice().try_into().map_err(|_| Error::Count)?;
    slots.par_iter_mut().zip(parts).try_for_each(consume)
}

#[repr(C)]
pub struct Locus<'a> {
    ctx: &'a Context,
    cls: &'a Container<101, 3>,
    scl: &'a SpotClearinghouse,
    ftr: &'a FeeTracker,
    ust: &'a Container<104, 9>,
    chn: &'a Leaf<105, u8>,
    pdl: &'a Leaf<34, u8>,
    ua_r: &'a Container<107, 4>,
    blp: &'a Container<108, 42>,
    qus: &'a Container<17, 3>,
    ctr: &'a Leaf<110, [u64; 32]>,
    uac: &'a Container<111, 9>,
    vlt: &'a Container<112, 4>,
    hcm: &'a Leaf<113, u8>,
    pmu: &'a Leaf<54, u64>,
    msc: &'a Container<115, 8>,
}

impl RootInput<Sink> for Locus<'_> {
    #[unsafe(export_name = "visit_locus")]
    fn visit(&self, out: &mut Node) -> Status {
        parallel(
            out,
            [
                &[self.ctx],
                &[self.cls],
                &[self.scl],
                &[self.ftr],
                &[self.ust],
                &[self.chn],
                &[self.pdl],
                &[self.ua_r],
                &[self.blp],
                &[self.qus],
                &[self.ctr],
                &[self.uac],
                &[self.vlt],
                &[self.hcm],
                &[self.pmu],
                &[self.msc],
            ],
        )
    }

    #[unsafe(export_name = "init_locus")]
    fn create(&self) -> Node {
        Node::children::<16>()
    }
}

// Retain the slot destructor as in the existing Locus worker control.
#[unsafe(no_mangle)]
pub fn slot_drop() -> unsafe fn(*mut Option<Node>) {
    std::ptr::drop_in_place
}

// Keep a second use of the underlying zip callback, using the 59-child
// checkpoint arity from root_dispatch. This is a codegen context only.
#[cfg(not(omit_root))]
#[unsafe(export_name = "slots_59")]
pub fn slots59(out: &mut Node, parts: [Part; root_dispatch::ROOT_SLOTS]) -> Status {
    parallel(out, parts)
}

#[cfg(test)]
mod tests;

// Expose the outer descriptor to inspect both methods on the same object.
#[unsafe(no_mangle)]
pub fn as_input<'a>(capture: &'a Locus<'a>) -> &'a dyn RootInput<Sink> {
    capture
}
