use serde::Serialize;

#[derive(Serialize)]
pub struct GossipPriorityParams {
    pub gm: u64,
}
#[derive(Serialize)]
pub struct Other {
    pub signers_other: u64,
}
#[derive(Serialize)]
pub struct Outer {
    pub a: u64,
    pub gpc: GossipPriorityParams,
    pub other: Other,
    pub b: u64,
    pub o0: O0,
    pub o1: O1,
    pub o2: O2,
    pub o3: O3,
    pub o4: O4,
    pub o5: O5,
}
#[derive(Serialize)]
pub struct O0 {
    pub signers_o0: u64,
    pub n0: u64,
}
#[derive(Serialize)]
pub struct O1 {
    pub signers_o1: u64,
    pub n1: u64,
}
#[derive(Serialize)]
pub struct O2 {
    pub signers_o2: u64,
    pub n2: u64,
}
#[derive(Serialize)]
pub struct O3 {
    pub signers_o3: u64,
    pub n3: u64,
}
#[derive(Serialize)]
pub struct O4 {
    pub signers_o4: u64,
    pub n4: u64,
}
#[derive(Serialize)]
pub struct O5 {
    pub signers_o5: u64,
    pub n5: u64,
}

#[inline(never)]
pub fn write(v: &Outer) -> String {
    let mut w: Vec<u64> = std::hint::black_box(Vec::new());
    w.reserve(std::hint::black_box(7));
    std::hint::black_box(w);
    serde_json::to_string_pretty(v).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_boundaries() {
        for gm in [0, 1, 9, 10, 127, 128, 1 << 63, u64::MAX] {
            let params = GossipPriorityParams { gm };
            let mut buf = Vec::new();
            serde_json::to_writer_pretty(&mut buf, &params).unwrap();
            assert_eq!(buf, format!("{{\n  \"gm\": {gm}\n}}").as_bytes());
        }
    }
}
