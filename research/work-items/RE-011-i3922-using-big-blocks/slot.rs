    // #115 0x2666d20 tries fixed bytes before the integer representation.
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    #[allow(dead_code)]
    enum JsonStorageKey {
        Fixed(alloy_primitives::B256),
        Quantity(U256),
    }
