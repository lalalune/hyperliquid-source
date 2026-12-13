use node115_base::data_cache::CacheKey;

pub const NODE_METADATA_CACHE: CacheKey<'static> = CacheKey("node_metadata");
pub const NODE_ARTIFACT_CACHE: CacheKey<'static> = CacheKey("node_artifact_2");

/// Resolve the shared path for the metadata check and artifact reads and writes.
/// At #115 0x59429ee the lazy config lookup precedes selection of the suffix.
#[inline(never)]
pub fn cache_path(key: &CacheKey<'_>) -> String {
    key.path(&global_constants::STATIC_CONFIG.cham_dir)
}

/// The startup writer at 0x5942c00 passes the same location to the
/// serializer and to the failure path. The callback owns the write.
///
/// # Panics
/// A failed cache write aborts publication of the verified artifact.
#[track_caller]
#[inline(never)]
pub fn write_cache<E: std::fmt::Debug>(
    key: &CacheKey<'_>,
    write: impl FnOnce(&str, &'static std::panic::Location<'static>) -> Result<(), E>,
) {
    write(&cache_path(key), std::panic::Location::caller()).unwrap()
}
