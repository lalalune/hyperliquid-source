pub fn read_number(bytes: &[u8]) -> serde_json::Result<serde_json::Number> {
    serde_json::from_slice(bytes)
}
