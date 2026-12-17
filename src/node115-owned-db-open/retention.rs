//! #115 options kept alive across open. Only the leading ownership fields
//! of a family descriptor participate in this projection.
extern crate alloc;
use crate::resources::RetainedOptions;
use alloc::{sync::Arc, vec::Vec};

impl<E, C> Clone for RetainedOptions<E, C> {
    fn clone(&self) -> Self {
        Self {
            environment: self.environment.clone(),
            primary_cache: self.primary_cache.clone(),
            block: self.block.clone(),
        }
    }
}

impl<E, C> RetainedOptions<E, C> {
    /// Snapshot before the native open. Even an empty family list keeps
    /// one record. Identical handles in distinct fields own separate counts.
    pub fn retain_for_open(&self, families: &[Self]) -> Vec<Self> {
        core::iter::once(self.clone())
            .chain(families.iter().cloned())
            .collect()
    }
}

/// Rust owners after #115 EVM block cache installation and before open.
/// Field order also gives the release order when open unwinds.
pub struct EvmCacheOwners<C> {
    options: RetainedOptions<(), C>,
    local: Arc<C>,
    block: Arc<C>,
}

impl<C> EvmCacheOwners<C> {
    pub fn new(cache: C) -> Self {
        let local = Arc::new(cache);
        let block = Arc::clone(&local);
        let options = RetainedOptions {
            environment: None,
            primary_cache: None,
            block: Some(Some(Arc::clone(&block))),
        };
        Self {
            options,
            local,
            block,
        }
    }

    pub fn cache(&self) -> &C {
        &self.local
    }

    /// The caller keeps all three temporary owners during the open.
    pub fn retain_for_open(&self) -> Vec<RetainedOptions<(), C>> {
        debug_assert!(Arc::ptr_eq(&self.local, &self.block));
        self.options.retain_for_open(&[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_open_record_survives_the_evm_caller() {
        let frame = EvmCacheOwners::new(1);
        assert_eq!(Arc::strong_count(&frame.local), 3);
        let owner = Arc::downgrade(&frame.local);
        let retained = frame.retain_for_open();
        assert_eq!(retained.len(), 1);
        assert!(retained[0].primary_cache.is_none());
        assert!(retained[0].environment.is_none());
        assert!(Arc::ptr_eq(
            retained[0].block.as_ref().unwrap().as_ref().unwrap(),
            &frame.local
        ));
        assert_eq!(owner.strong_count(), 4);
        drop(frame);
        assert_eq!(owner.strong_count(), 1);
        drop(retained);
        assert!(owner.upgrade().is_none());
    }

    #[test]
    fn discarded_open_keeps_all_caller_owners() {
        let frame = EvmCacheOwners::new(2);
        drop(frame.retain_for_open());
        assert_eq!(Arc::strong_count(&frame.local), 3);
    }
}
