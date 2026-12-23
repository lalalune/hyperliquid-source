/// Logical fields touched after the reload parser returns. The type parameters
/// represent owned values, without assuming a native layout or parser ABI.
pub struct ReloadCache<P, C> {
    pub payload: P,
    pub metadata: [u32; 3],
    pub carrier: Option<C>,
}

impl<P, C> ReloadCache<P, C> {
    /// Apply an already admitted parser result after any failure diagnostic.
    /// Err represents raw tag 2. The caller has already checked metadata.
    ///
    /// Assignment order matters even during unwinding. If old payload cleanup
    /// unwinds, its replacement is installed while the old metadata and carrier
    /// remain. If old carrier cleanup unwinds, the new option is installed.
    pub fn apply_parsed(&mut self, new: [u32; 3], parsed: Result<P, C>) {
        match parsed {
            Ok(payload) => {
                self.payload = payload;
                self.metadata = new;
                self.carrier = None;
            }
            Err(carrier) => self.carrier = Some(carrier),
        }
    }
}
