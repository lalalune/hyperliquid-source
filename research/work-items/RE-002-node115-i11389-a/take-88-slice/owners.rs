type Map = BTreeMap<u64,[u64;3]>;
type Head = Result<VecDeque<[u64;4]>,Map>;
#[no_mangle]
pub fn retain() -> (unsafe fn(*mut Vec<Row>),unsafe fn(*mut [Row]),unsafe fn(*mut Head),unsafe fn(*mut Box<[Row]>),unsafe fn(*mut VecDeque<Row>)) {
    use std::ptr::drop_in_place as d;
    (d,d,d,d,d)
}
#[no_mangle]
pub fn next() -> fn(&mut std::collections::btree_map::IntoIter<u64,[u64;3]>) -> Option<(u64,[u64;3])> { Iterator::next }
