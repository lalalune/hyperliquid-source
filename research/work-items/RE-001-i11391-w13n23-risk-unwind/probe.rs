// SPDX-License-Identifier: MIT
// Independent wrapper model; helper contracts are opaque, not reconstructed.
#[repr(C)]
pub struct Tier { pub bound:u64, pub deduction:u64, pub leverage:u8 }
#[repr(C)]
pub struct Snapshot { pub name:String, pub tiers:Vec<Tier>, pub metadata:u64 }
#[repr(C)]
pub struct Stored { pub name:String, pub map:[u64;4], pub metadata:u64 }
#[repr(C)]
pub struct Row { pub words:[u64;4], pub leverage:u8 }
#[repr(C)]
pub struct IterState { pub tag:u64, pub option_ptr:usize, pub next:*const Tier, pub next_end:*const Tier, pub skip:usize, pub first:*const Tier, pub end:*const Tier, pub tail:[usize;2] }
extern "Rust" {
    fn collect_rows(state:&mut IterState)->Vec<Row>;
    fn build_map(rows:Vec<Row>)->[u64;4];
    fn calibration_step(data:&[u8])->usize;
}
// Calibration chosen before the holdout build: the owner must survive an opaque call.
#[no_mangle]
pub fn calibration(data:Vec<u8>)->usize { unsafe { calibration_step(&data) } }
#[no_mangle]
pub fn convert(input:Snapshot)->Stored {
    let start=input.tiers.as_ptr();
    let end=unsafe { start.add(input.tiers.len()) };
    let mut state=IterState {tag:1,option_ptr:0,next:start,next_end:end,skip:1,first:start,end,tail:[0,0]};
    let rows=unsafe {collect_rows(&mut state)};
    let map=unsafe {build_map(rows)};
    Stored {name:input.name,map,metadata:input.metadata}
}
