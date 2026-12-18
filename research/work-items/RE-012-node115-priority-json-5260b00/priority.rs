pub mod at_5260b00 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct NodeGossipPriorityConfig {
        #[serde(default)] pub enabled: bool,
        #[serde(default)] pub ip_to_override_index: Read<TreeMap<[u64; 2]>, 0x4dab910>,
    }
}
