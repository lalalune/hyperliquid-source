#![no_std]
#![forbid(unsafe_code)]

use node115_owned_db_open::unwind::{Cleanup, OpenFailure};

/// Calls in the core default-family open (0x57c6530) that can transfer
/// control to a cleanup pad before the result is available. Sizes describe
/// the live temporaries at the call, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreFailure {
    Collect,
    ConvertPath,
    BuildCString {
        path_capacity: i64,
    },
    FormatNulError {
        input_capacity: u64,
        path_capacity: i64,
    },
    CreateDirectory {
        c_string_size: u64,
    },
    OpenDefault {
        c_string_size: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreCleanup {
    FreeNulInput(u64),
    FreeConvertedPath(u64),
    DropOpenScratch,
    ClearFirstByte,
    FreeCString(u64),
    DropRetained,
    DropDescriptors,
    Outer(Cleanup),
}

impl CoreFailure {
    /// Visit release operations until unwinding resumes. A negative path
    /// capacity skips deallocation. The C string store
    /// precedes even the size test, so it requires a writable first byte.
    /// As for OpenFailure, nested cleanup failures are outside this model.
    pub fn cleanup(self, mut emit: impl FnMut(CoreCleanup)) {
        use CoreCleanup::*;
        use CoreFailure::*;

        match self {
            Collect | ConvertPath => {}
            BuildCString { path_capacity } | FormatNulError { path_capacity, .. } => {
                if let FormatNulError {
                    input_capacity: n @ 1..,
                    ..
                } = self
                {
                    emit(FreeNulInput(n));
                }
                if path_capacity > 0 {
                    emit(FreeConvertedPath(path_capacity as u64));
                }
            }
            CreateDirectory { c_string_size } | OpenDefault { c_string_size } => {
                if matches!(self, OpenDefault { .. }) {
                    emit(DropOpenScratch);
                }
                emit(ClearFirstByte);
                if c_string_size != 0 {
                    emit(FreeCString(c_string_size));
                }
            }
        }
        if !matches!(self, Collect) {
            emit(DropRetained);
        }
        emit(DropDescriptors);
        OpenFailure::OpenCall.cleanup(|action| emit(Outer(action)));
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::{CoreCleanup, CoreFailure};
    use node115_owned_db_open::unwind::Cleanup;
    use std::vec;
    use std::vec::Vec;

    fn collect(failure: CoreFailure) -> Vec<CoreCleanup> {
        let mut out = Vec::new();
        failure.cleanup(|step| out.push(step));
        out
    }

    const OUTER_TAIL: [CoreCleanup; 5] = [
        CoreCleanup::Outer(Cleanup::DestroyOptions),
        CoreCleanup::Outer(Cleanup::DropOptionsRecord),
        CoreCleanup::Outer(Cleanup::ReleaseCache),
        CoreCleanup::Outer(Cleanup::DropBlockOptions),
        CoreCleanup::Outer(Cleanup::ReleaseDirectory),
    ];

    #[test]
    fn collect_skips_retained_drop_and_runs_descriptors_then_outer_open_call() {
        let mut expected = vec![CoreCleanup::DropDescriptors];
        expected.extend_from_slice(&OUTER_TAIL);
        assert_eq!(collect(CoreFailure::Collect), expected);
    }

    #[test]
    fn convert_path_drops_retained_before_descriptors_and_outer_chain() {
        let mut expected = vec![CoreCleanup::DropRetained, CoreCleanup::DropDescriptors];
        expected.extend_from_slice(&OUTER_TAIL);
        assert_eq!(collect(CoreFailure::ConvertPath), expected);
    }

    #[test]
    fn build_c_string_frees_converted_path_only_when_capacity_is_positive() {
        let mut expected_pos = vec![
            CoreCleanup::FreeConvertedPath(64),
            CoreCleanup::DropRetained,
            CoreCleanup::DropDescriptors,
        ];
        expected_pos.extend_from_slice(&OUTER_TAIL);
        assert_eq!(
            collect(CoreFailure::BuildCString { path_capacity: 64 }),
            expected_pos
        );

        let mut expected_nonpos = vec![CoreCleanup::DropRetained, CoreCleanup::DropDescriptors];
        expected_nonpos.extend_from_slice(&OUTER_TAIL);
        for cap in [0, -1, i64::MIN] {
            assert_eq!(
                collect(CoreFailure::BuildCString { path_capacity: cap }),
                expected_nonpos
            );
        }
    }

    #[test]
    fn format_nul_error_orders_nul_input_before_converted_path_with_zero_and_negative_bounds() {
        let mut expected_both = vec![
            CoreCleanup::FreeNulInput(32),
            CoreCleanup::FreeConvertedPath(96),
            CoreCleanup::DropRetained,
            CoreCleanup::DropDescriptors,
        ];
        expected_both.extend_from_slice(&OUTER_TAIL);
        assert_eq!(
            collect(CoreFailure::FormatNulError {
                input_capacity: 32,
                path_capacity: 96,
            }),
            expected_both
        );

        let mut expected_input_only = vec![
            CoreCleanup::FreeNulInput(1),
            CoreCleanup::DropRetained,
            CoreCleanup::DropDescriptors,
        ];
        expected_input_only.extend_from_slice(&OUTER_TAIL);
        assert_eq!(
            collect(CoreFailure::FormatNulError {
                input_capacity: 1,
                path_capacity: -8,
            }),
            expected_input_only
        );

        let mut expected_path_only = vec![
            CoreCleanup::FreeConvertedPath(1),
            CoreCleanup::DropRetained,
            CoreCleanup::DropDescriptors,
        ];
        expected_path_only.extend_from_slice(&OUTER_TAIL);
        assert_eq!(
            collect(CoreFailure::FormatNulError {
                input_capacity: 0,
                path_capacity: 1,
            }),
            expected_path_only
        );

        let mut expected_neither = vec![CoreCleanup::DropRetained, CoreCleanup::DropDescriptors];
        expected_neither.extend_from_slice(&OUTER_TAIL);
        assert_eq!(
            collect(CoreFailure::FormatNulError {
                input_capacity: 0,
                path_capacity: 0,
            }),
            expected_neither
        );
    }

    #[test]
    fn create_directory_and_open_default_clear_first_byte_even_when_c_string_size_is_zero() {
        let mut expected_dir_zero = vec![
            CoreCleanup::ClearFirstByte,
            CoreCleanup::DropRetained,
            CoreCleanup::DropDescriptors,
        ];
        expected_dir_zero.extend_from_slice(&OUTER_TAIL);
        assert_eq!(
            collect(CoreFailure::CreateDirectory { c_string_size: 0 }),
            expected_dir_zero
        );

        let mut expected_dir_nonzero = vec![
            CoreCleanup::ClearFirstByte,
            CoreCleanup::FreeCString(48),
            CoreCleanup::DropRetained,
            CoreCleanup::DropDescriptors,
        ];
        expected_dir_nonzero.extend_from_slice(&OUTER_TAIL);
        assert_eq!(
            collect(CoreFailure::CreateDirectory { c_string_size: 48 }),
            expected_dir_nonzero
        );

        let mut expected_open_zero = vec![
            CoreCleanup::DropOpenScratch,
            CoreCleanup::ClearFirstByte,
            CoreCleanup::DropRetained,
            CoreCleanup::DropDescriptors,
        ];
        expected_open_zero.extend_from_slice(&OUTER_TAIL);
        assert_eq!(
            collect(CoreFailure::OpenDefault { c_string_size: 0 }),
            expected_open_zero
        );

        let mut expected_open_nonzero = vec![
            CoreCleanup::DropOpenScratch,
            CoreCleanup::ClearFirstByte,
            CoreCleanup::FreeCString(128),
            CoreCleanup::DropRetained,
            CoreCleanup::DropDescriptors,
        ];
        expected_open_nonzero.extend_from_slice(&OUTER_TAIL);
        assert_eq!(
            collect(CoreFailure::OpenDefault { c_string_size: 128 }),
            expected_open_nonzero
        );
    }
}
