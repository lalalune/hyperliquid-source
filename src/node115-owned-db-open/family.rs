//! Column family input to the #115 open collectors. The native option
//! owner is opaque. Only the retained handles are copied into the DB.
extern crate alloc;
use crate::resources::RetainedOptions;
use alloc::string::String;

#[repr(C)]
pub struct FamilyDescriptor<E, C, N> {
    pub retained: RetainedOptions<E, C>,
    pub native: N,
    pub name: String,
}

impl<E, C> RetainedOptions<E, C> {
    /// Move an already cloned base into the first slot. Descriptor names
    /// and native handles remain with the caller, including on unwind.
    pub fn into_family_records<'a, N>(
        self,
        families: &'a [FamilyDescriptor<E, C, N>],
    ) -> impl DoubleEndedIterator<Item = Self> + 'a
    where
        E: 'a,
        C: 'a,
    {
        core::iter::once(self).chain(families.iter().map(|family| family.retained.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{sync::Arc, vec::Vec};

    #[test]
    fn base_moves_and_native_owner_never_enters_the_database() {
        let shared = Arc::new(());
        let native = Arc::new(());
        let record = || RetainedOptions {
            environment: Some(shared.clone()),
            primary_cache: None,
            block: Some(Some(shared.clone())),
        };
        let families = [FamilyDescriptor {
            retained: record(),
            native: native.clone(),
            name: "default".into(),
        }];
        let mut records = record().into_family_records(&families);
        assert_eq!(Arc::strong_count(&shared), 5);
        let base = records.next().unwrap();
        assert_eq!(Arc::strong_count(&shared), 5);
        let tail: Vec<_> = records.collect();
        assert_eq!(Arc::strong_count(&shared), 7);
        drop(families);
        assert_eq!(Arc::strong_count(&native), 1);
        drop(base);
        assert_eq!(Arc::strong_count(&shared), 3);
        drop(tail);
        assert_eq!(Arc::strong_count(&shared), 1);
    }
}
