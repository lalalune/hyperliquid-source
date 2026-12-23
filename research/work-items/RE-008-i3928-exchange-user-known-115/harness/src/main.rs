//! Rebuild harness for the #115 Exchange user lookup over clearinghouse and spot user maps (project-authored, MIT).
mod comp;
mod ex;
mod types;
use std::hint::black_box;
use types::*;
type Wide = Exchange<[u8; 0xb70]>;
fn main() {
    black_box(Exchange::<()>::user_known as fn(&Exchange<()>, &Address) -> bool);
    black_box(Wide::user_known as fn(&Wide, &Address) -> bool);
    black_box(comp::cu0 as fn(&Clearinghouse, &Address) -> u64);
    black_box(comp::cs0 as fn(&Exchange<()>, &Address) -> u64);
    black_box(comp::cu1 as fn(&Clearinghouse, &Address) -> u64);
    black_box(comp::cs1 as fn(&Exchange<()>, &Address) -> u64);
    black_box(comp::cu2 as fn(&Clearinghouse, &Address) -> u64);
    black_box(comp::cs2 as fn(&Exchange<()>, &Address) -> u64);
    black_box(comp::cu3 as fn(&Clearinghouse, &Address) -> u64);
    black_box(comp::cs3 as fn(&Exchange<()>, &Address) -> u64);
    black_box(comp::cu4 as fn(&Clearinghouse, &Address) -> u64);
    black_box(comp::cs4 as fn(&Exchange<()>, &Address) -> u64);
    black_box(comp::cu5 as fn(&Clearinghouse, &Address) -> u64);
    black_box(comp::cs5 as fn(&Exchange<()>, &Address) -> u64);
    black_box(comp::ru0 as fn(&mut Clearinghouse, &Address) -> u64);
    black_box(comp::rs0 as fn(&mut Exchange<()>, &Address) -> u64);
    black_box(comp::ru1 as fn(&mut Clearinghouse, &Address) -> u64);
    black_box(comp::rs1 as fn(&mut Exchange<()>, &Address) -> u64);
    black_box(comp::ru2 as fn(&mut Clearinghouse, &Address) -> u64);
    black_box(comp::rs2 as fn(&mut Exchange<()>, &Address) -> u64);
}
