use super::*;
fn rows(m: &L1Map<u64,[u8;32]>) -> Vec<(u64,[u8;32])> {
    match m { L1Map::Small(v)=>v.iter().copied().collect(), L1Map::Large(v)=>v.iter().map(|(&k,&v)|(k,v)).collect() }
}
fn fixture(n:usize)->Vec<(u64,[u8;32])> {
 (0..n).map(|i| { let k=if i+1==n {u64::MAX} else {i as u64*3}; (k,[i as u8;32]) }).collect()
}
#[test]
fn wrapped_ring_all_cutoffs_and_rotations() {
 let mut wrapped = 0;
 for n in [0,1,2,31,32,33,50,51,63,64,65] {
  let expected=fixture(n);
  for rotation in 0..=n+1 {
   for key in expected.iter().flat_map(|x| [x.0.saturating_sub(1),x.0,x.0.saturating_add(1)]).chain([0,u64::MAX]) {
    let mut ring=VecDeque::with_capacity(n+7);
    for _ in 0..rotation { ring.push_back((0,[0;32])); }
    for _ in 0..rotation { ring.pop_front(); }
    ring.extend(expected.iter().copied());
    if !ring.as_slices().1.is_empty() { wrapped += 1; }
    let mut m=L1Map::Small(ring);
    let tail=m.split_off(&key);
    assert_eq!(rows(&m),expected.iter().copied().filter(|x|x.0<key).collect::<Vec<_>>());
    assert_eq!(rows(&tail),expected.iter().copied().filter(|x|x.0>=key).collect::<Vec<_>>());
    assert!(matches!(m,L1Map::Small(_)) && matches!(tail,L1Map::Small(_)));
   }
  }
 }
 assert!(wrapped > 0, "fixtures must include physically wrapped storage");
 println!("physically wrapped split fixtures: {wrapped}");
}
#[test]
fn tree_partition_both_demotion_boundaries() {
 for n in [0,1,31,32,33,50,51,63,64,65,127,1024] {
  let expected=fixture(n);
  for key in expected.iter().map(|x|x.0).chain([0,u64::MAX]) {
   let mut m=L1Map::Large(expected.iter().copied().collect());
   let tail=m.split_off(&key);
   let low:Vec<_>=expected.iter().copied().filter(|x|x.0<key).collect();
   let high:Vec<_>=expected.iter().copied().filter(|x|x.0>=key).collect();
   assert_eq!(rows(&m),low);assert_eq!(rows(&tail),high);
   assert_eq!(matches!(m,L1Map::Small(_)),low.len()<32);
   assert_eq!(matches!(tail,L1Map::Small(_)),high.len()<32);
  }
 }
}
