// Layout probes only. These types do not establish the nested JSON formats.
models! {
    m_40: u64, ([u8; 24], Option<[u8; 7]>);
    m_56: [u8; 8], ([u32; 6], Option<[u8; 23]>);
    m_41: [u8; 20], Option<Option<[u8; 20]>>;
    // Same sizes, different alignment or niche.
    m_156: u64, ([u8; 24], Option<[u8; 23]>);
    m_141: [u8; 20], Option<[u8; 20]>;
}
