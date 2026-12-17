// SPDX-License-Identifier: MIT
#[path="probe.rs"] mod probe;
use probe::*;
fn check(keys: &[u64]) {
    let mut rows: Vec<Row> = keys.iter().enumerate().map(|(i,&bound)| Row { bound, payload: [i as u64, !(i as u64), u64::MAX, 0] }).collect();
    let ptr = rows.as_ptr(); let cap = rows.capacity();
    // Independent oracle selects final indices of contiguous runs; no swaps/dedup.
    let expected: Vec<Row> = (0..rows.len()).filter(|&i| i+1 == rows.len() || rows[i].bound != rows[i+1].bound).map(|i| rows[i].clone()).collect();
    compact(&mut rows);
    assert_eq!(rows, expected); assert_eq!(ptr, rows.as_ptr()); assert_eq!(cap, rows.capacity());
}
#[test] fn all_short_runs() {
    for n in 0..=7 { for mut code in 0..3usize.pow(n) {
        let mut keys=vec![0;n as usize]; for k in &mut keys { *k=(code%3) as u64; code/=3; } check(&keys);
    }}
}
#[test] fn boundaries_and_payloads() {
    assert_eq!(std::mem::size_of::<Row>(),40);
    for n in [0,1,2,19,20,21,63,64,65,127,256,1024] {
        for run in [1,2,3,7,64,1024] { check(&(0..n).map(|i| (i/run) as u64).collect::<Vec<_>>()); }
        check(&vec![u64::MAX;n]);
        check(&(0..n).map(|i| if i%2==0 {0} else {u64::MAX}).collect::<Vec<_>>());
    }
    for bit in 0..64 {check(&[0,1u64<<bit,1u64<<bit,0,u64::MAX]);}
}
#[test] fn calibration_conversion() {
    let s=RateState{prefix:[0;0x4e0],rate:0.5};
    for (a,b) in [(0,0.0),(1,0.5),(-1,-0.5),(i64::MIN,-4611686018427387904.0),(i64::MAX,4611686018427387904.0)] {assert_eq!(rate_prefix(&s,a),b);}
}
