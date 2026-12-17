//! Offline release order when an EVM database open unwinds (#115, 0x4524660).
//! A site describes a call leaving by exception, regardless of whether the
//! concrete callee can actually unwind in a particular build.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenFailure {
    HomeGuard,
    MissingBlockOptions,
    MissingCache,
    CacheAllocation,
    MissingOptions,
    OpenCall,
    Unwrap {
        error_capacity: u64,
    },
    /// Output +0x50 has already received the directory reference.
    PublishedOptionsDrop,
    PublishedCacheDrop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cleanup {
    FreeError,
    DestroyOptions,
    DropOptionsRecord,
    DestroyUnsharedCache,
    ReleaseCache,
    DropBlockOptions,
    ReleaseDirectory,
}

impl OpenFailure {
    /// Emit the outer frame's remaining work in order. Each release includes
    /// the last-reference check, delegated to the owner of the resource.
    /// Assumes the cleanup operations themselves return normally.
    pub fn cleanup(self, mut emit: impl FnMut(Cleanup)) {
        use Cleanup::*;
        use OpenFailure::*;

        match self {
            HomeGuard | MissingBlockOptions => return emit(ReleaseDirectory),
            MissingCache | PublishedCacheDrop => {}
            CacheAllocation => emit(DestroyUnsharedCache),
            MissingOptions | PublishedOptionsDrop => emit(ReleaseCache),
            OpenCall | Unwrap { .. } => {
                if let Unwrap {
                    error_capacity: 1..,
                } = self
                {
                    emit(FreeError);
                }
                emit(DestroyOptions);
                emit(DropOptionsRecord);
                emit(ReleaseCache);
            }
        }
        emit(DropBlockOptions);
        if !matches!(self, PublishedOptionsDrop | PublishedCacheDrop) {
            emit(ReleaseDirectory);
        }
    }
}
