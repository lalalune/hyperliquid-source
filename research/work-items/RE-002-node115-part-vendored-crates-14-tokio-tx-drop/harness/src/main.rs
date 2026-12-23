//! MIT. Compile-only probe for node 115 tokio 1.53.1 chan::Tx<T, S>::drop bodies (0x2cdacc0, 0x2cdaf10, 0x2cdb160, 0x2cdb3b0).
//! Payloads model only the slot sizes seen in the target blocks (8, 24, 40 and 88 bytes); the payload types of the node
//! are not established. The filler functions are a build device: they make the root unit large enough that, at two
//! codegen units, chan::Tx::drop and list::Tx::close share a unit while the drop glue of the sender holders sits in the
//! other one. In that layout close is inlined into an out-of-line Tx::drop, as in the node. No claim about the node units.
use std::hint::black_box;
use std::sync::Arc;
use tokio::sync::mpsc;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct CountedU<T>(pub mpsc::UnboundedSender<T>, pub Arc<u64>);
pub struct CountedB<T>(pub mpsc::Sender<T>, pub Arc<u64>);
pub struct PairU<T>(pub u64, pub mpsc::UnboundedSender<T>);
#[inline(never)]
fn ub<const N: usize>() {
    let (tx, rx) = mpsc::unbounded_channel::<[u64; N]>();
    black_box(std::ptr::drop_in_place::<CountedU<[u64; N]>> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<PairU<[u64; N]>> as unsafe fn(_));
    drop(black_box(tx.clone()));
    drop(black_box(tx));
    drop(black_box(rx));
}
#[inline(never)]
fn bd<const N: usize>() {
    let (tx, rx) = mpsc::channel::<[u32; N]>(black_box(8));
    black_box(std::ptr::drop_in_place::<CountedB<[u32; N]>> as unsafe fn(_));
    drop(black_box(tx.clone()));
    drop(black_box(tx));
    drop(black_box(rx));
}
macro_rules! filler {
    ($($name:ident $m:literal),*) => { $(
        #[inline(never)]
        pub fn $name(v: &mut Vec<u64>, k: u64) {
            for j in 0..k {
                v.push(j * $m);
                if v.len() > 1000 { v.sort(); v.dedup(); }
            }
            let s: u64 = v.iter().map(|x| x.wrapping_mul($m + 5)).sum();
            v.push(s);
        }
    )* };
}
filler!(r0 102, r1 103, r2 104, r3 105, r4 106, r5 107, r6 108, r7 109, r8 110, r9 111, r10 112, r11 113, r12 114, r13 115, r14 116, r15 117, r16 118, r17 119, r18 120, r19 121, r20 122, r21 123, r22 124, r23 125, r24 126, r25 127, r26 128, r27 129, r28 130, r29 131, r30 132, r31 133, r32 134, r33 135, r34 136, r35 137, r36 138, r37 139, r38 140, r39 141, r40 142, r41 143, r42 144, r43 145, r44 146, r45 147, r46 148, r47 149, r48 150, r49 151, r50 152, r51 153, r52 154, r53 155, r54 156, r55 157, r56 158, r57 159, r58 160, r59 161);
fn main() {
    let mut v: Vec<u64> = vec![];
    r0(&mut v, black_box(0)); r1(&mut v, black_box(1)); r2(&mut v, black_box(2)); r3(&mut v, black_box(3)); r4(&mut v, black_box(4)); r5(&mut v, black_box(5)); r6(&mut v, black_box(6)); r7(&mut v, black_box(7)); r8(&mut v, black_box(8)); r9(&mut v, black_box(9)); r10(&mut v, black_box(10)); r11(&mut v, black_box(11)); r12(&mut v, black_box(12)); r13(&mut v, black_box(13)); r14(&mut v, black_box(14)); r15(&mut v, black_box(15)); r16(&mut v, black_box(16)); r17(&mut v, black_box(17)); r18(&mut v, black_box(18)); r19(&mut v, black_box(19)); r20(&mut v, black_box(20)); r21(&mut v, black_box(21)); r22(&mut v, black_box(22)); r23(&mut v, black_box(23)); r24(&mut v, black_box(24)); r25(&mut v, black_box(25)); r26(&mut v, black_box(26)); r27(&mut v, black_box(27)); r28(&mut v, black_box(28)); r29(&mut v, black_box(29)); r30(&mut v, black_box(30)); r31(&mut v, black_box(31)); r32(&mut v, black_box(32)); r33(&mut v, black_box(33)); r34(&mut v, black_box(34)); r35(&mut v, black_box(35)); r36(&mut v, black_box(36)); r37(&mut v, black_box(37)); r38(&mut v, black_box(38)); r39(&mut v, black_box(39)); r40(&mut v, black_box(40)); r41(&mut v, black_box(41)); r42(&mut v, black_box(42)); r43(&mut v, black_box(43)); r44(&mut v, black_box(44)); r45(&mut v, black_box(45)); r46(&mut v, black_box(46)); r47(&mut v, black_box(47)); r48(&mut v, black_box(48)); r49(&mut v, black_box(49)); r50(&mut v, black_box(50)); r51(&mut v, black_box(51)); r52(&mut v, black_box(52)); r53(&mut v, black_box(53)); r54(&mut v, black_box(54)); r55(&mut v, black_box(55)); r56(&mut v, black_box(56)); r57(&mut v, black_box(57)); r58(&mut v, black_box(58)); r59(&mut v, black_box(59));
    black_box(ub::<1> as fn()); black_box(ub::<3> as fn()); black_box(ub::<5> as fn()); black_box(ub::<11> as fn());
    black_box(bd::<2> as fn()); black_box(bd::<6> as fn()); black_box(bd::<10> as fn()); black_box(bd::<22> as fn());
}
