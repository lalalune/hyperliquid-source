use serde::Serialize;
#[derive(Serialize)]
struct Volume(u64);
impl Volume {
    fn zero(&self) -> bool {
        self.0 == 0
    }
}
fn zero(x: &u64) -> bool {
    *x == 0
}
#[derive(Serialize)]
struct Bucket {
    #[serde(rename = "V", skip_serializing_if = "Volume::zero")]
    v: Volume,
    #[serde(rename = "U", skip_serializing_if = "zero")]
    u: u64,
    #[serde(rename = "C", skip_serializing_if = "zero")]
    c: u64,
    #[serde(skip_serializing_if = "zero")]
    r: u64,
    #[serde(rename = "F", skip_serializing_if = "zero")]
    f: u64,
    #[serde(rename = "T", skip_serializing_if = "zero")]
    t: u64,
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Writer<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
fn main() {
    std::hint::black_box(Bucket::serialize::<&mut Writer> as *const ());
    std::hint::black_box(
        serde_json::to_vec_pretty(&std::hint::black_box(Bucket {
            v: Volume(1),
            u: 2,
            c: 3,
            r: 4,
            f: 5,
            t: 6,
        }))
        .unwrap(),
    );
}

#[test]
fn subsets() {
    assert_eq!(std::mem::size_of::<Bucket>(), 48);
    for mask in 0..64_u8 {
        let mut values = [0_u64; 6];
        let mut lines = Vec::new();
        for (i, key) in "VUCrFT".chars().enumerate() {
            if mask & (1 << i) != 0 {
                values[i] = [u64::MAX, 1, 9, 10, 9999, 10000][i];
                lines.push(format!("  \"{key}\": {}", values[i]));
            }
        }
        let [v, u, c, r, f, t] = values;
        let bucket = Bucket {
            v: Volume(v),
            u,
            c,
            r,
            f,
            t,
        };
        let want = if lines.is_empty() {
            "{}".into()
        } else {
            format!("{{\n{}\n}}", lines.join(",\n"))
        };
        assert_eq!(serde_json::to_vec_pretty(&bucket).unwrap(), want.as_bytes());
    }
}
