//! Stand-in element types for outlined `SeqAccess::next_element::<T>` instances.
//! Each type only fixes the size and niche of an element; the names, field order and field types are ours.
use super::*;

macro_rules! stand_in {
    ($name:ident, $head:ty, $words:expr, $rows:expr) => {
        #[derive(De)]
        struct $name { a: $head, pad: [u64; $words], rows: [[u64; 16]; $rows] }
    };
}
// The first word is a string capacity: the element keeps one niche value of its own.
stand_in!(Cap3, Option<String>, 3, 0);
stand_in!(Cap6, Option<String>, 6, 0);
stand_in!(Cap12, Option<String>, 12, 0);
stand_in!(Cap35, Option<String>, 3, 2);
// The first field is an eight-byte tag with two values.
stand_in!(Wide6, Option<u64>, 6, 0);
stand_in!(Wide9, Option<u64>, 9, 0);
stand_in!(Wide29, Option<u64>, 13, 1);
stand_in!(Wide40, Option<u64>, 8, 2);
stand_in!(Wide373, Option<u64>, 5, 23);
#[derive(De)]
enum Three { A, B, C }
/// A word followed by a three-valued byte.
#[derive(De)]
struct WordThree { a: u64, b: Three }
#[derive(De)]
struct F(f64, ());

/// One record with a field of each stand-in type, so that each element is read once by the derived sequence reader.
#[derive(De)]
struct Holder {
    a: Cap3, b: Cap6, c: Cap12, d: Cap35, e: Wide6, f: Wide9, g: Wide29, h: Wide40, i: Wide373,
    j: Option<Wide6>, k: Option<f64>, l: WordThree, m: F,
    x0: Vec<String>,
    x1: BTreeMap<String, u64>,
    x2: Option<String>,
    x3: Vec<(String, f64)>,
    x4: BTreeMap<u64, Vec<String>>,
    x5: VecDeque<u64>,
    x6: Option<Vec<u32>>,
    x7: String,
    x8: Vec<String>,
    x9: BTreeMap<String, u64>,
    x10: Option<String>,
    x11: Vec<(String, f64)>,
    x12: BTreeMap<u64, Vec<String>>,
    x13: VecDeque<u64>,
    x14: Option<Vec<u32>>,
    x15: String,
    x16: Vec<String>,
    x17: BTreeMap<String, u64>,
    x18: Option<String>,
    x19: Vec<(String, f64)>,
    x20: BTreeMap<u64, Vec<String>>,
    x21: VecDeque<u64>,
    x22: Option<Vec<u32>>,
    x23: String,
    x24: Vec<String>,
    x25: BTreeMap<String, u64>,
    x26: Option<String>,
    x27: Vec<(String, f64)>,
    x28: BTreeMap<u64, Vec<String>>,
    x29: VecDeque<u64>,
    x30: Option<Vec<u32>>,
    x31: String,
    x32: Vec<String>,
    x33: BTreeMap<String, u64>,
    x34: Option<String>,
    x35: Vec<(String, f64)>,
    x36: BTreeMap<u64, Vec<String>>,
    x37: VecDeque<u64>,
    x38: Option<Vec<u32>>,
    x39: String,
}
/// A second record: the element readers that LLVM inlined as the first fields of `Holder` come after other fields here.
#[derive(De)]
struct Holder2 {
    y0: Vec<String>,
    y1: BTreeMap<String, u64>,
    y2: Option<String>,
    y3: Vec<(String, f64)>,
    y4: BTreeMap<u64, Vec<String>>,
    y5: VecDeque<u64>,
    y6: Option<Vec<u32>>,
    y7: String,
    y8: Vec<String>,
    y9: BTreeMap<String, u64>,
    y10: Option<String>,
    y11: Vec<(String, f64)>,
    y12: BTreeMap<u64, Vec<String>>,
    y13: VecDeque<u64>,
    y14: Option<Vec<u32>>,
    y15: String,
    y16: Vec<String>,
    y17: BTreeMap<String, u64>,
    y18: Option<String>,
    y19: Vec<(String, f64)>,
    y20: BTreeMap<u64, Vec<String>>,
    y21: VecDeque<u64>,
    y22: Option<Vec<u32>>,
    y23: String,
    y24: Vec<String>,
    y25: BTreeMap<String, u64>,
    y26: Option<String>,
    y27: Vec<(String, f64)>,
    y28: BTreeMap<u64, Vec<String>>,
    y29: VecDeque<u64>,
    y30: Option<Vec<u32>>,
    y31: String,
    y32: Vec<String>,
    y33: BTreeMap<String, u64>,
    y34: Option<String>,
    y35: Vec<(String, f64)>,
    y36: BTreeMap<u64, Vec<String>>,
    y37: VecDeque<u64>,
    y38: Option<Vec<u32>>,
    y39: String,
    a: Cap3, b: Cap6, c: Cap12, d: Cap35, e: Wide6, f: Wide9,
}
#[inline(never)]
pub fn run(b: &[u8]) {
    use_it::<Holder>(b); let _ = std::hint::black_box(serde_json::from_slice::<Holder>(b).map(std::mem::forget));
    use_it::<Vec<std::num::NonZeroI64>>(b); use_it::<BTreeMap<std::num::NonZeroI64, u64>>(b); use_it::<(std::num::NonZeroI64, u64)>(b);
    use_it::<Holder2>(b); let _ = std::hint::black_box(serde_json::from_slice::<Holder2>(b).map(std::mem::forget));
}
