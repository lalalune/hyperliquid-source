//! Cache names and paths at #115 0x59429e0. Keys come from the node.
//! The two formatting steps preserve the supplied text, including slashes.

pub struct CacheKey<'a>(pub &'a str);

impl CacheKey<'_> {
    #[inline]
    pub fn filename(&self) -> String {
        let suffix = if self.0 == "abci_state" {
            "rmp"
        } else {
            "json"
        };
        format!("{}.{suffix}", self.0)
    }

    /// The directory and name use String display at 0x5942ad3. No path
    /// expansion or file access takes place during formatting.
    #[inline]
    pub fn path(&self, cham_dir: &String) -> String {
        let filename = self.filename();
        format!("{}/hyperliquid_data/{filename}", *cham_dir)
    }
}

#[cfg(test)]
mod tests {
    use super::CacheKey;

    #[test]
    fn only_the_complete_state_key_selects_rmp() {
        let key = "abci_state";
        assert_eq!(CacheKey(key).filename(), "abci_state.rmp");
        for bit in 0..80 {
            let mut bytes = key.as_bytes().to_vec();
            bytes[bit / 8] ^= 1 << (bit % 8);
            if let Ok(other) = std::str::from_utf8(&bytes) {
                assert_eq!(CacheKey(other).filename(), format!("{other}.json"));
            }
        }
        for other in [
            "",
            "abci_stat",
            "Abci_state",
            "abci_state\0",
            "abci_state.rmp",
            "β",
        ] {
            assert_eq!(CacheKey(other).filename(), format!("{other}.json"));
        }
    }

    #[test]
    fn build_both_levels_without_normalizing() {
        let root = String::from("~/cham/");
        for (key, filename) in [
            ("node_metadata", "node_metadata.json"),
            ("node_artifact_2", "node_artifact_2.json"),
            ("abci_state", "abci_state.rmp"),
            ("α/b", "α/b.json"),
        ] {
            assert_eq!(
                CacheKey(key).path(&root),
                format!("~/cham//hyperliquid_data/{filename}")
            );
        }
        assert_eq!(CacheKey("").path(&String::new()), "/hyperliquid_data/.json");
    }
}
