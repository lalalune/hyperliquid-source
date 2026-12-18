struct Coin(String);
type User = [u8; 20];
#[repr(C)]
pub struct Book([u64; 34], usize);
pub struct Row {
    coin: Coin,
    side: bool,
    price: f64,
    amount: f64,
    id: u64,
    time: u64,
    trigger: String,
    active: bool,
    px: f64,
    children: Vec<Row>,
    position: bool,
    reduce: bool,
    name: String,
    orig: f64,
    tif: u8,
    cloid: Option<[u8; 16]>,
}
