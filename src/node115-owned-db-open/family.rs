//! Column family input to the #115 open collectors. The native option
//! owner is opaque. Only the retained handles are copied into the DB.
extern crate alloc;
use crate::resources::RetainedOptions;
use alloc::{collections::BTreeMap, ffi::CString, string::String, vec::Vec};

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

// Both failed default creation and name conversion reach 0x3d602c9.
// Keep retained copies alive throughout the forward descriptor walk.
struct Pending<'a, E, C, N, F: FnMut(N)> {
    prepared: &'a mut PreparedFamilies<E, C, N>,
    release: Option<F>,
}

impl<E, C, N, F: FnMut(N)> Drop for Pending<'_, E, C, N, F> {
    fn drop(&mut self) {
        let Some(release) = &mut self.release else {
            return;
        };
        release_descriptors(core::mem::take(&mut self.prepared.descriptors), release);
    }
}

fn release_descriptors<E, C, N>(
    descriptors: Vec<FamilyDescriptor<E, C, N>>,
    mut release: impl FnMut(N),
) {
    for descriptor in descriptors {
        drop(descriptor.name);
        release(descriptor.native);
        drop(descriptor.retained);
    }
}

// Before default insertion the unwind order is reversed from Pending.
// Declare the retained vector after this guard so it drops first.
struct EarlyDescriptors<E, C, N, F: FnMut(N)> {
    input: Vec<FamilyDescriptor<E, C, N>>,
    release: F,
}

impl<E, C, N, F: FnMut(N)> Drop for EarlyDescriptors<E, C, N, F> {
    fn drop(&mut self) {
        release_descriptors(core::mem::take(&mut self.input), &mut self.release);
    }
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
        descriptors: Vec<FamilyDescriptor<E, C, N>>,
        create_options: impl FnOnce() -> Option<N>,
    ) -> Self {
        Self::prepare_with_cleanup(base, descriptors, create_options, drop)
    }

    /// For opaque option words supply their non-unwinding destructor here.
    /// On success ownership transfers to the returned descriptors.
    pub fn prepare_with_cleanup(
        base: &RetainedOptions<E, C>,
        descriptors: Vec<FamilyDescriptor<E, C, N>>,
        create_options: impl FnOnce() -> Option<N>,
        release: impl FnMut(N),
    ) -> Self {
        let retained = base.clone().into_family_records(&descriptors).collect();
        Self::finish(retained, descriptors, create_options, release)
    }

    /// #115 open_cf before the plain/named split. Directory creation sees
    /// original Unix path bytes. Pass the returned C string to native open,
    /// and the original path to open_database for the result's path copy.
    /// The directory callback supplies a displayed error on failure.
    /// The release callback must not unwind.
    pub fn prepare_at(
        base: &RetainedOptions<E, C>,
        descriptors: Vec<FamilyDescriptor<E, C, N>>,
        path: &[u8],
        directory: impl FnOnce(&[u8], u32, bool) -> Result<(), String>,
        create_options: impl FnOnce() -> Option<N>,
        release: impl FnMut(N),
    ) -> Result<(CString, Self), String> {
        Self::prepare_at_with_error(base, descriptors, path, directory, create_options, release)
    }

    /// Preserve a typed directory error (including std::io::Error) until
    /// formatting finishes. Creation, formatting and payload destruction
    /// can unwind before default insertion. Release must never unwind.
    pub fn prepare_at_with_error<D: core::fmt::Display>(
        base: &RetainedOptions<E, C>,
        descriptors: Vec<FamilyDescriptor<E, C, N>>,
        path: &[u8],
        directory: impl FnOnce(&[u8], u32, bool) -> Result<(), D>,
        create_options: impl FnOnce() -> Option<N>,
        mut release: impl FnMut(N),
    ) -> Result<(CString, Self), String> {
        let mut early = EarlyDescriptors {
            input: descriptors,
            release: &mut release,
        };
        let retained = base.clone().into_family_records(&early.input).collect();
        let name = CString::new(String::from_utf8_lossy(path).as_bytes())
            .map_err(|error| alloc::format!("Failed to convert path to CString: {error}"))
            .and_then(|name| {
                directory(path, 0o777, true).map_err(|error| {
                    alloc::format!("Failed to create RocksDB directory: `{error}`.")
                })?;
                Ok(name)
            })?;
        let descriptors = core::mem::take(&mut early.input);
        drop(early);
        Ok((
            name,
            Self::finish(retained, descriptors, create_options, release),
        ))
    }

    fn finish(
        retained: Vec<RetainedOptions<E, C>>,
        descriptors: Vec<FamilyDescriptor<E, C, N>>,
        create_options: impl FnOnce() -> Option<N>,
        release: impl FnMut(N),
    ) -> Self {
        if !descriptors.is_empty() && !descriptors.iter().any(|d| d.name == "default") {
            let mut prepared = Self {
                retained,
                descriptors,
            };
            let mut pending = Pending {
                prepared: &mut prepared,
                release: Some(release),
            };
            let name = String::from("default");
            let native = create_options().expect("Could not create RocksDB options");
            pending.prepared.descriptors.push(FamilyDescriptor {
                retained: RetainedOptions {
                    environment: None,
                    primary_cache: None,
                    block: None,
                },
                native,
                name,
            });
            pending.release = None;
            drop(pending);
            return prepared;
        }
        Self {
            retained,
            descriptors,
        }
    }
}

/// Outcome at the boundary before the DB pointer check, with raw or mapped handles.
/// Values are opaque address words. No native resource is released here.
#[derive(Debug, PartialEq, Eq)]
pub enum FamilyCall<T, H = Vec<usize>> {
    Plain,
    NativeError(T),
    MissingHandle(String),
    Collected { database: usize, handles: H },
}

impl<E, C> PreparedFamilies<E, C, usize> {
    /// The callback supplies base options and path via its environment.
    /// Name pointers are valid only during this call. An error from the
    /// callback takes precedence over unwritten or null output handles.
    pub fn call_families<T>(
        &self,
        open: impl FnOnce(i32, &[*const core::ffi::c_char], &[usize], &mut [usize]) -> Result<usize, T>,
    ) -> FamilyCall<T> {
        self.collect_handles(open, |handles| handles)
    }

    /// Build the intermediate family tree before the database word is
    /// checked. Equal names retain the first key and the last handle.
    pub fn map_families<T>(
        &self,
        open: impl FnOnce(i32, &[*const core::ffi::c_char], &[usize], &mut [usize]) -> Result<usize, T>,
    ) -> FamilyCall<T, BTreeMap<String, usize>> {
        self.map_into(open, &mut BTreeMap::new())
    }

    fn map_into<T>(
        &self,
        open: impl FnOnce(i32, &[*const core::ffi::c_char], &[usize], &mut [usize]) -> Result<usize, T>,
        tree: &mut BTreeMap<String, usize>,
    ) -> FamilyCall<T, BTreeMap<String, usize>> {
        self.collect_handles(open, |handles| {
            for (descriptor, handle) in self.descriptors.iter().zip(handles) {
                tree.insert(descriptor.name.clone(), handle);
            }
            core::mem::take(tree)
        })
    }

    fn collect_handles<T, H>(
        &self,
        open: impl FnOnce(i32, &[*const core::ffi::c_char], &[usize], &mut [usize]) -> Result<usize, T>,
        collect: impl FnOnce(Vec<usize>) -> H,
    ) -> FamilyCall<T, H> {
        if self.descriptors.is_empty() {
            return FamilyCall::Plain;
        }
        let names = self.c_names();
        let pointers: Vec<_> = names.iter().map(|name| name.as_ptr()).collect();
        let mut handles = alloc::vec![0; self.descriptors.len()];
        let options: Vec<_> = self.descriptors.iter().map(|d| d.native).collect();
        match open(handles.len() as i32, &pointers, &options, &mut handles) {
            Err(error) => FamilyCall::NativeError(error),
            Ok(_) if handles.contains(&0) => FamilyCall::MissingHandle(String::from(
                "Received null column family handle from DB.",
            )),
            Ok(database) => FamilyCall::Collected {
                database,
                handles: collect(handles),
            },
        }
    }
}

/// Logical result fields after the successful directory and path checks.
/// Native DB and family words remain opaque. No native Drop is supplied.
pub struct OpenedDatabase<E, C, H = usize> {
    pub path: Vec<u8>,
    pub retained: Vec<RetainedOptions<E, C>>,
    pub database: core::num::NonZeroUsize,
    pub families: BTreeMap<String, H>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum OpenFailure<T> {
    Native(T),
    MissingHandle(String),
    NullDatabase(String),
}

impl<E, C> PreparedFamilies<E, C, usize> {
    /// Both native callbacks capture the checked path and base options.
    /// The release callback models options destruction and must not unwind.
    /// Descriptor options are also released if name conversion panics.
    pub fn open_database<T>(
        self,
        path: &[u8],
        plain: impl FnOnce() -> Result<usize, T>,
        named: impl FnOnce(i32, &[*const core::ffi::c_char], &[usize], &mut [usize]) -> Result<usize, T>,
        release_options: impl FnMut(usize),
    ) -> Result<OpenedDatabase<E, C>, OpenFailure<T>> {
        self.open_with_families(path, plain, named, release_options, core::convert::identity)
    }

    /// Convert only the surviving family words after a non-null DB return.
    /// The wrapper receives each word once in key order. It must not unwind.
    /// Callers supplying owning wrappers must keep the database alive until
    /// those wrappers have been released.
    pub fn open_with_families<T, H>(
        mut self,
        path: &[u8],
        plain: impl FnOnce() -> Result<usize, T>,
        named: impl FnOnce(i32, &[*const core::ffi::c_char], &[usize], &mut [usize]) -> Result<usize, T>,
        mut release_options: impl FnMut(usize),
        wrap: impl FnMut(usize) -> H,
    ) -> Result<OpenedDatabase<E, C, H>, OpenFailure<T>> {
        // #115 0x3d5fff7 reaches the same forward descriptor cleanup
        // when the name collector unwinds, before retained copies drop.
        // The insertion landing pad at 0x3d5ffff releases descriptors
        // (0x3d602ce) before the partially populated map (0x3d602de).
        let mut partial = BTreeMap::new();
        let outcome = {
            let pending = Pending {
                prepared: &mut self,
                release: Some(&mut release_options),
            };
            pending.prepared.map_into(named, &mut partial)
        };
        let (word, families) = match outcome {
            FamilyCall::Plain => (plain().map_err(OpenFailure::Native)?, BTreeMap::new()),
            FamilyCall::NativeError(error) => return Err(OpenFailure::Native(error)),
            FamilyCall::MissingHandle(message) => return Err(OpenFailure::MissingHandle(message)),
            FamilyCall::Collected { database, handles } => (database, handles),
        };
        let database = core::num::NonZeroUsize::new(word).ok_or_else(|| {
            OpenFailure::NullDatabase(String::from("Could not initialize database."))
        })?;
        Ok(OpenedDatabase {
            path: path.to_vec(),
            retained: self.retained,
            database,
            families: wrap_families(families, wrap),
        })
    }
}

pub(crate) fn wrap_families<H>(
    words: BTreeMap<String, usize>,
    mut wrap: impl FnMut(usize) -> H,
) -> BTreeMap<String, H> {
    words
        .into_iter()
        .map(|(key, word)| (key, wrap(word)))
        .collect()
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
