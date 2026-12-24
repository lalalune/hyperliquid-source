
/// Build device (appended to guardenv.rs by build.sh): an upstream instance of the 48-byte vote-row push,
/// so the probe calls RawVec::grow_one through the GOT as node 115 does (0x43bc3d0).
#[inline(never)]
pub fn up_push(rows: &mut Vec<([u8; 20], (f64, node115_base::time::NaiveDateTime))>, row: ([u8; 20], (f64, node115_base::time::NaiveDateTime))) {
    rows.push(row);
}
