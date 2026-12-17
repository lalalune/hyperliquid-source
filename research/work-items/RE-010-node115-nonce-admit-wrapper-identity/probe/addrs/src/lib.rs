pub type Address = [u8; 20];
static SET_A: [Address; 8] = [[1; 20], [2; 20], [3; 20], [4; 20], [5; 20], [6; 20], [7; 20], [8; 20]];
static SET_B: [Address; 8] = [[9; 20], [10; 20], [11; 20], [12; 20], [13; 20], [14; 20], [15; 20], [16; 20]];
pub fn in_set_a(a: &Address) -> bool { SET_A.contains(a) }
pub fn in_set_b(a: &Address) -> bool { SET_B.contains(a) }
