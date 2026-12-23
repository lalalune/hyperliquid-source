use node115_certificate_long_sort::{ScratchPlan, qc_scratch_plan, tc_scratch_plan};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (kind, count) = line.split_once(' ').unwrap();
        let plan = match kind {
            "QC" => qc_scratch_plan,
            "TC" => tc_scratch_plan,
            _ => panic!("invalid certificate kind"),
        };
        match plan(count.parse().unwrap()) {
            ScratchPlan::NoRequest => println!("short"),
            ScratchPlan::CapacityOverflow => println!("overflow"),
            ScratchPlan::Allocate { rows, bytes, eager } => {
                println!("{rows} {bytes} {}", u8::from(eager))
            }
        }
    }
}
