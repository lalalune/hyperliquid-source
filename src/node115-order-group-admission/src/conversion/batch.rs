//! Perp preparation in #115 0x59316a0. Caller scratch survives row boundaries.
//! The callee's separate stack and account data are supplied per visited row.
use super::{
    asset::Registry, spot::SpotRegistry, AdmissionError, Batch, Checks, Image, InputRow, Market,
    PriceBuffers, ProjectionError,
};

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Group(ProjectionError),
    Row { index: usize, cause: AdmissionError },
}

impl From<ProjectionError> for Error {
    fn from(error: ProjectionError) -> Self {
        Self::Group(error)
    }
}

/// The callee's initialized scratch and callbacks must describe the same
/// snapshot as the registries. These queries do not update the book.
pub trait Snapshot<'a>: Checks {
    fn market(&self, asset: u64) -> Market<'a>;
    fn account(&self, user: &[u8; 20], asset: u64) -> Option<u32>;
    fn limit(&self, tag: [u8; 21], asset: u64, weight: u64) -> u64;
    fn scratch(&self, index: usize) -> (Image, [u8; 24]);
}

pub struct Book<'a> {
    pub registry: Registry<'a>,
    pub spot: SpotRegistry<'a>,
    pub identity: [u8; 20],
}

impl<'a> Book<'a> {
    /// Supply the result of 0x3bf0630 over the whole slice. The descriptor
    /// represents the final native vector, independent of Rust allocation.
    /// Only successful groups transfer ownership of the prepared prefix.
    pub fn prepare(
        &self,
        input: &[u8; 88],
        rows: &[InputRow],
        descriptor: [u64; 2],
        snapshot: &mut impl Snapshot<'a>,
        output: &mut Image,
        precheck: impl FnOnce(&[InputRow], u32) -> Image,
    ) -> Result<Batch, Error> {
        super::run(
            input,
            rows,
            descriptor,
            snapshot,
            output,
            |_, rows, priority| precheck(rows, priority),
            |state, index, row, destination| {
                let (slot, tail) = state.scratch(index);
                self.registry
                    .admit_asset(
                        row,
                        &self.identity,
                        PriceBuffers { slot, destination },
                        &self.spot,
                        |asset| state.market(asset),
                        |context, buffers| {
                            context.convert_row(
                                row,
                                &self.identity,
                                buffers,
                                &tail,
                                |user, asset| state.account(user, asset),
                                |tag, asset, weight| state.limit(tag, asset, weight),
                            )
                        },
                    )
                    .map_err(|cause| Error::Row { index, cause })
            },
        )
    }
}
