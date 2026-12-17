//! Column family input to the #115 open collectors. The native option
//! owner is opaque. Only the retained handles are copied into the DB.
extern crate alloc;
use crate::resources::RetainedOptions;
use alloc::{ffi::CString, string::String, vec::Vec};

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

/// State at the entry to family name conversion, or plain open for
/// an empty descriptor list. The extra default never joins retained.
pub struct PreparedFamilies<E, C, N> {
    pub retained: Vec<RetainedOptions<E, C>>,
    pub descriptors: Vec<FamilyDescriptor<E, C, N>>,
}

impl<E, C, N> PreparedFamilies<E, C, N> {
    /// Collect owned, terminated names after default insertion. Open
    /// panics at the first interior NUL, dropping the completed prefix.
    pub fn c_names(&self) -> Vec<CString> {
        self.descriptors
            .iter()
            .map(|d| CString::new(d.name.as_bytes()).unwrap())
            .collect()
    }

    /// Model the successful directory path. A missing native options
    /// handle is fatal before either vector is handed to native open.
    pub fn prepare(
        base: &RetainedOptions<E, C>,
        mut descriptors: Vec<FamilyDescriptor<E, C, N>>,
        create_options: impl FnOnce() -> Option<N>,
    ) -> Self {
        let retained = base.clone().into_family_records(&descriptors).collect();
        if !descriptors.is_empty() && !descriptors.iter().any(|d| d.name == "default") {
            let name = String::from("default");
            let native = create_options().expect("Could not create RocksDB options");
            descriptors.push(FamilyDescriptor {
                retained: RetainedOptions {
                    environment: None,
                    primary_cache: None,
                    block: None,
                },
                native,
                name,
            });
        }
        Self {
            retained,
            descriptors,
        }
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

    #[test]
    #[should_panic(expected = "Could not create RocksDB options")]
    fn failed_default_creation_stops_before_name_conversion() {
        let empty = || RetainedOptions::<(), ()> {
            environment: None,
            primary_cache: None,
            block: None,
        };
        let descriptor = FamilyDescriptor {
            retained: empty(),
            native: 1,
            name: "named".into(),
        };
        PreparedFamilies::prepare(&empty(), Vec::from([descriptor]), || None);
    }
}
