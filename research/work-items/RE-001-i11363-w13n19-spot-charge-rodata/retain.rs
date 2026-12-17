// SPDX-License-Identifier: MIT
extern crate exchange_spot_deploy as source;
#[no_mangle]
#[inline(never)]
pub fn retain_charge(c: u64, f: u64, row: &mut source::SpotDeployLedgerRow) -> source::SpotDeployChargeOutcome {
    source::evaluate_spot_deploy_charge(c, f, row)
}
fn main() { std::hint::black_box(retain_charge as usize); }
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn refusal_boundary() {
        for c in [source::SPOT_DEPLOY_COUNTER_LIMIT + 1, u64::MAX] {
            let mut row=source::SpotDeployLedgerRow{marked:false,charge:123};
            assert_eq!(retain_charge(c, u64::MAX, &mut row),source::SpotDeployChargeOutcome::Refused{tag:0xee,message:"could not convert perp usdc to spot"});
            assert!(!row.marked); assert_eq!(row.charge,123);
        }
        let mut row=source::SpotDeployLedgerRow::default();
        assert_eq!(retain_charge(source::SPOT_DEPLOY_COUNTER_LIMIT,0,&mut row),source::SpotDeployChargeOutcome::ZeroChargeNoDebit);
        assert!(row.marked); assert_eq!(row.charge,0);
    }
    #[test] fn fee_boundaries() {
        for f in [0,1,99,100,101,u64::MAX] {
            assert_eq!(source::ceil_div_100(f) as u128,(f as u128+99)/100);
        }
    }
}
