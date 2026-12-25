impl State {
    pub fn probe(profiles: L1Map<Key, Profile>, outer: Outer, threshold: u64) -> State {
        Self {
            before: [0; 26],
            profiles,
            outer,
            gap: [0; 63],
            threshold,
        }
    }
}
