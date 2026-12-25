pub fn json_all(b: &str) {
    #[cfg(feature = "lookups")]
    crate::lookups::all();
    crate::maps::json(b);
}
