#![no_std]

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
