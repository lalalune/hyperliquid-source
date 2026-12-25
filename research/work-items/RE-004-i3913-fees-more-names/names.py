"""Give two committed harnesses the type names of #115: names.py seq|content FILE."""
import sys
from pathlib import Path

mode, path = sys.argv[1], Path(sys.argv[2])
text = path.read_text()


def put(old, new):
    global text
    assert text.count(old) == 1, old
    text = text.replace(old, new)


if mode == "content":
    text = text.replace("BuilderShare", "SubBuilder")
else:
    put("macro_rules! run", """/// Records under the names of #115; `Boms` and `Discount` are newtypes there.
pub mod named {
    use super::*;
    #[derive(Deserialize)] pub struct Boms(pub f64);
    #[derive(Deserialize)] pub struct Discount(pub f64);
    #[derive(Deserialize)] pub struct MmFees { pub maker_fraction_cutoff: f64, pub add: f64 }
    #[derive(Deserialize)] pub struct StakeDiscount { pub boms: Boms, pub discount: Discount }
    /// The stored form of a set of nonces: #115 turns the list into a ring buffer and checks its order.
    #[derive(Deserialize)] pub struct NonceSetDe(pub Vec<u64>);
    #[derive(Deserialize)] #[serde(from = "NonceSetDe")] pub struct NonceSet(pub VecDeque<u64>);
    impl From<NonceSetDe> for NonceSet { fn from(x: NonceSetDe) -> Self { let q = VecDeque::from(x.0); assert!(q.iter().zip(q.iter().skip(1)).all(|(a, b)| a < b)); NonceSet(q) } }
}
pub mod shaped { use super::*; #[derive(Deserialize)] pub struct StakeDiscount { pub boms: L1<f64>, pub discount: L1<f64> } }
macro_rules! run""")
    put("pub fn run_all(raw: &[u8]) {\n", """pub fn run_all(raw: &[u8]) {
    run!(raw; named::MmFees, named::StakeDiscount, shaped::StakeDiscount, ([u8; 20], named::NonceSet), Vec<([u8; 20], named::NonceSet)>, S2<named::NonceSet, L1<u64>>, S1<named::NonceSet>, Vec<named::NonceSet>, (L1<u64>, named::NonceSet));
""")
path.write_text(text)
