use crate::rows::{Record, Source};

pub fn project(m: &ext::L1Map<u64, Source>) -> Vec<(u64, Record)> {
    m.iter()
        .filter_map(|(k, v)| if v.tag == 2 { None } else { Some((*k, v.record.clone())) })
        .collect()
}

