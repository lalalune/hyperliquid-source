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
#[cfg(test)]
impl Row {
    pub fn sample(id: u64) -> Self {
        Self {
            coin: Coin(String::from("X")),
            side: false,
            price: 0.,
            amount: 0.,
            id,
            time: 0,
            trigger: String::new(),
            active: false,
            px: 0.,
            children: Vec::new(),
            position: false,
            reduce: false,
            name: String::new(),
            orig: 0.,
            tif: 0,
            cloid: None,
        }
    }
    pub fn key(&self) -> u64 {
        self.id
    }
}
