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
    /// Supply the result of 0x3bf0630 over the whole slice. Pass a fixed
    /// descriptor or Storage::Track to project allocation and release calls.
    /// Cold exits stop the trace before any unwinding.
    /// Only successful groups transfer ownership of the prepared prefix.
    pub fn prepare<'h>(
        &self,
        input: &[u8; 88],
        rows: &[InputRow],
        descriptor: impl Into<super::storage::Storage<'h>>,
        snapshot: &mut impl Snapshot<'a>,
        output: &mut Image,
        precheck: impl FnOnce(&[InputRow], u32) -> Image,
    ) -> Result<Batch, Error> {
        super::run(
            input,
            rows,
            descriptor.into(),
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

impl<'a> Book<'a> {
    /// Run the priority check with the same state and row span as conversion.
    /// Supply initialized caller scratch before the first helper call.
    pub fn prepare_checked<'h>(
        &self,
        input: &[u8; 88],
        rows: &[InputRow],
        descriptor: impl Into<super::storage::Storage<'h>>,
        snapshot: &mut impl Snapshot<'a>,
        output: &mut Image,
        mut scratch: Image,
    ) -> Result<Batch, Error> {
        let config = self.registry.state[0x43c8..0x4408].try_into().unwrap();
        self.prepare(input, rows, descriptor, snapshot, output, |span, bid| {
            super::priority::check(&mut scratch, config, bid, span);
            scratch
        })
    }
}
