//! Owned projection of #115's storage-key read callee, 0x3d5e960..0x3d5eb99.
//! Backend handles are abstract: this module neither links nor starts RocksDB.
//! Native Rust ABI, allocation failure and unwind identity are not reproduced.

/// Operations at the native read boundary. Handles are opaque non-owning tokens;
/// only the explicit destruction operations release their associated resources.
/// An error takes precedence over the returned pin token. In that case the pin
/// token must own no resource, matching the native C API error contract.
pub trait ReadBackend {
    type Options: Copy;
    type Pin: Copy;
    type Error;
    fn create_options(&self) -> Option<Self::Options>;
    /// Must accept None: the target calls destruction even for a null options handle.
    fn destroy_options(&self, options: Option<Self::Options>);
    /// The key is borrowed only for this call. A pin is independent of its storage.
    fn get(&self, options: Self::Options, key: &[u8]) -> ReadOutcome<Self::Pin, Self::Error>;
    /// Bytes of the backend C error, optionally including its terminator.
    fn error_bytes<'a>(&self, error: &'a Self::Error) -> &'a [u8];
    fn free_error(&self, error: Self::Error);
    fn destroy_pin(&self, pin: Self::Pin);
}

pub struct ReadOutcome<P, E> {
    pub pin: Option<P>,
    pub error: Option<E>,
}

/// An owned successful pin; its backend must outlive it.
pub struct PinnedValue<'a, B: ReadBackend> {
    token: B::Pin,
    backend: &'a B,
}
impl<B: ReadBackend> PinnedValue<'_, B> {
    pub fn token(&self) -> B::Pin {
        self.token
    }
}
impl<B: ReadBackend> Drop for PinnedValue<'_, B> {
    fn drop(&mut self) {
        self.backend.destroy_pin(self.token);
    }
}
struct Options<'a, B: ReadBackend> {
    token: Option<B::Options>,
    backend: &'a B,
}
impl<B: ReadBackend> Drop for Options<'_, B> {
    fn drop(&mut self) {
        self.backend.destroy_options(self.token);
    }
}
const OPTIONS_ERROR: &str = "Unable to create RocksDB read options. This is a fairly trivial call, and its failure may be indicative of a mis-compiled or mis-loaded RocksDB library.";

/// Read an encoded storage key, preserving error/absence/presence and ownership.
/// Backend operations are assumed to return normally, as at the native C ABI
/// boundary. Block selection, key encoding and stored-word decoding are separate.
pub fn read_encoded_key<B: ReadBackend>(
    backend: &B,
    key: Vec<u8>,
) -> Result<Option<PinnedValue<'_, B>>, String> {
    let options = Options {
        token: backend.create_options(),
        backend,
    };
    // Owning the key in the inner call preserves key-before-options cleanup.
    read_with_options(backend, key, &options)
}
fn read_with_options<'a, B: ReadBackend>(
    backend: &'a B,
    key: Vec<u8>,
    options: &Options<'_, B>,
) -> Result<Option<PinnedValue<'a, B>>, String> {
    let Some(token) = options.token else {
        return Err(OPTIONS_ERROR.to_owned());
    };
    let outcome = backend.get(token, &key);
    if let Some(error) = outcome.error {
        let bytes = backend.error_bytes(&error);
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        let message = String::from_utf8_lossy(&bytes[..end]).into_owned();
        backend.free_error(error);
        return Err(message);
    }
    Ok(outcome.pin.map(|token| PinnedValue { token, backend }))
}
