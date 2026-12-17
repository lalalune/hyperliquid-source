// MIT. Independent arithmetic models, no target code executed or linked.
fn accepts(x:i64)->bool {
    (x as u64).wrapping_add(0xffdf3b645a1cac08)>0xffbe76c8b4395810 &&
    (x as u64).wrapping_add(0xffff574000000000)>=0xfffeae7ffffeae81
}
fn days(x:i64)->i32 {
    let high=((x as i128*0x1845c8a0ce512957_i128)>>64) as u64;
    ((high>>13) as u32).wrapping_add((high>>63) as u32) as i32
}
fn add_180(s:u32,n:u32)->(u32,u32,i64) {
    let frac=if n>=1_000_000_000 {n-1_000_000_000} else {n};
    let sum=s as i64+180; let sec=sum%86400;
    (sec as u32,frac,sum-sec)
}
#[test]
fn carry_boundaries(){
    for x in [i64::MIN,i64::MAX,-9223372036854776,-9223372036854775,
        9223372036854775,9223372036854776,-185542587273600,-185542587273599,
        -185542587273598,-86400,-1,0,1,86400,185542587187198,
        185542587187199,185542587187200] {
        assert_eq!(accepts(x),(-185542587273599..=185542587187199).contains(&x));
        if accepts(x) {assert_eq!(days(x),(x/86400) as i32);}
    }
    let mut state=115u64;
    for _ in 0..100_000 {
        state=state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let x=(state%371085174460799) as i64-185542587273599;
        assert!(accepts(x)); assert_eq!(days(x),(x/86400) as i32);
    }
    assert_eq!(days(-185542587273599),i32::MIN);
    assert_eq!(days(185542587187199),i32::MAX);
}
#[test]
fn every_second_and_fraction_edges(){
    let mut counts=[0;2];
    for s in 0..86400 {
        for n in [0,1,999999999,1000000000,1999999999] {
            let (sec,frac,carry)=add_180(s,n);
            assert_eq!(sec,(s+180)%86400); assert_eq!(frac,n%1000000000);
            assert_eq!(carry,if s<86220 {0} else {86400});
            assert!(accepts(carry)); assert_eq!(days(carry),if s<86220 {0} else {1});
            counts[(carry/86400) as usize]+=1;
        }
    }
    assert_eq!(counts,[431100,900]);
}
#[test]
fn strict_fallback_comparison(){
    let max=(0x7fffd6dei32,86399u32,999999999u32);
    assert!((max.0,86399,999999998)<max);
    assert!(!(max<max));
    assert!(!((max.0,86399,1000000000)<max));
    assert!((-1i32,u32::MAX,u32::MAX)<(0,0,0));
    assert!(!((0i32,u32::MAX,0)<(0,0,0)));
    assert!(!((0i32,0,u32::MAX)<(0,0,0)));
}
