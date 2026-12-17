//! Final ownership of a successful #115 database open.
extern crate alloc;
use crate::family::OpenedDatabase;
use alloc::sync::Arc;
use core::num::NonZeroUsize;

/// A shared database and the directory reference that must outlive it.
/// The close callback and family destructors must not unwind.
pub struct DatabaseOwner<E, C, H, D, F: FnMut(NonZeroUsize)> {
    opened: OpenedDatabase<E, C, H>,
    directory: Option<Arc<D>>,
    close: F,
}

impl<E, C, H> OpenedDatabase<E, C, H> {
    /// Adopt this result once. Family values must own their respective
    /// handle releases. The callback supplies the native DB close effect.
    pub fn into_shared<D, F: FnMut(NonZeroUsize)>(
        self,
        directory: Option<Arc<D>>,
        close: F,
    ) -> Arc<DatabaseOwner<E, C, H, D, F>> {
        Arc::new(DatabaseOwner {
            opened: self,
            directory,
            close,
        })
    }
}

impl<E, C, H, D, F: FnMut(NonZeroUsize)> DatabaseOwner<E, C, H, D, F> {
    pub fn opened(&self) -> &OpenedDatabase<E, C, H> {
        &self.opened
    }

    pub fn directory(&self) -> Option<&D> {
        self.directory.as_deref()
    }
}

impl<E, C, H, D, F: FnMut(NonZeroUsize)> Drop for DatabaseOwner<E, C, H, D, F> {
    fn drop(&mut self) {
        // The map must be empty before close. Automatic field drops then
        // release the copied path and retained records before the directory.
        self.opened.families.clear();
        (self.close)(self.opened.database);
    }
}
