//! Lock identity allocation and incident edge removal in node #115.
use super::{CodeLocation, name::LockIdRef};
use std::{
    collections::HashMap,
    hash::BuildHasher,
    panic::Location,
    sync::atomic::{AtomicU64, Ordering},
};

impl LockIdRef {
    /// Allocate the token and use the caller's file and line as the other key fields.
    #[track_caller]
    pub fn next(counter: &AtomicU64) -> Self {
        let token = counter.fetch_add(1, Ordering::Relaxed);
        let site = Location::caller();
        Self {
            location: CodeLocation {
                fln: site.file(),
                line: site.line(),
            },
            token,
        }
    }

    /// Run after releasing the name table, even if there was no entry for this key.
    pub fn remove_incident_edges<V, S: BuildHasher>(
        &self,
        edges: &mut HashMap<(Self, Self), V, S>,
    ) {
        edges.retain(|&(a, b), _| a != *self && b != *self);
    }
}
