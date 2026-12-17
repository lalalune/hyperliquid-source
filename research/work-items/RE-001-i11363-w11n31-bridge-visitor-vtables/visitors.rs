// SPDX-License-Identifier: MIT
// Independently authored formatting-only visitor model.
use std::fmt;
pub trait Expected: Sync { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result; }
pub struct Bridge2;
impl Expected for Bridge2 { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("struct Bridge2") } }
#[no_mangle]
pub static VT_Bridge2: &dyn Expected = &Bridge2;
pub struct BridgeValidatorSet;
impl Expected for BridgeValidatorSet { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("struct BridgeValidatorSet") } }
#[no_mangle]
pub static VT_BridgeValidatorSet: &dyn Expected = &BridgeValidatorSet;
pub struct EthEventId;
impl Expected for EthEventId { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("struct EthEventId") } }
#[no_mangle]
pub static VT_EthEventId: &dyn Expected = &EthEventId;
pub struct PendingWithdrawals;
impl Expected for PendingWithdrawals { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("struct PendingWithdrawals") } }
#[no_mangle]
pub static VT_PendingWithdrawals: &dyn Expected = &PendingWithdrawals;
pub struct TotalWithdrawal;
impl Expected for TotalWithdrawal { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("struct TotalWithdrawal") } }
#[no_mangle]
pub static VT_TotalWithdrawal: &dyn Expected = &TotalWithdrawal;
pub struct VoteEthDepositAction;
impl Expected for VoteEthDepositAction { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("struct VoteEthDepositAction") } }
#[no_mangle]
pub static VT_VoteEthDepositAction: &dyn Expected = &VoteEthDepositAction;
pub struct VoteEthFinalizedValidatorSetUpdateAction;
impl Expected for VoteEthFinalizedValidatorSetUpdateAction { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("struct VoteEthFinalizedValidatorSetUpdateAction") } }
#[no_mangle]
pub static VT_VoteEthFinalizedValidatorSetUpdateAction: &dyn Expected = &VoteEthFinalizedValidatorSetUpdateAction;
pub struct VoteEthFinalizedWithdrawalAction;
impl Expected for VoteEthFinalizedWithdrawalAction { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("struct VoteEthFinalizedWithdrawalAction") } }
#[no_mangle]
pub static VT_VoteEthFinalizedWithdrawalAction: &dyn Expected = &VoteEthFinalizedWithdrawalAction;
pub struct BridgeEpoch;
impl Expected for BridgeEpoch { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("tuple struct BridgeEpoch") } }
#[no_mangle]
pub static VT_BridgeEpoch: &dyn Expected = &BridgeEpoch;
pub struct BridgeValidator;
impl Expected for BridgeValidator { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("tuple struct BridgeValidator") } }
#[no_mangle]
pub static VT_BridgeValidator: &dyn Expected = &BridgeValidator;
pub struct DestinationChainId;
impl Expected for DestinationChainId { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("tuple struct DestinationChainId") } }
#[no_mangle]
pub static VT_DestinationChainId: &dyn Expected = &DestinationChainId;
pub struct EventType;
impl Expected for EventType { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("enum EventType") } }
#[no_mangle]
pub static VT_EventType: &dyn Expected = &EventType;
pub struct FinishedDeposit;
impl Expected for FinishedDeposit { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("struct FinishedDeposit") } }
#[no_mangle]
pub static VT_FinishedDeposit: &dyn Expected = &FinishedDeposit;
pub struct L1ValidatorVoteBridgeDepositAction;
impl Expected for L1ValidatorVoteBridgeDepositAction { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("struct L1ValidatorVoteBridgeDepositAction") } }
#[no_mangle]
pub static VT_L1ValidatorVoteBridgeDepositAction: &dyn Expected = &L1ValidatorVoteBridgeDepositAction;
pub struct DestinationAndUsd;
impl Expected for DestinationAndUsd { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("struct DestinationAndUsd") } }
#[no_mangle]
pub static VT_DestinationAndUsd: &dyn Expected = &DestinationAndUsd;
pub struct UserAndUsd;
impl Expected for UserAndUsd { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("struct UserAndUsd") } }
#[no_mangle]
pub static VT_UserAndUsd: &dyn Expected = &UserAndUsd;
pub struct DepositVoteStats;
impl Expected for DepositVoteStats { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("struct DepositVoteStats") } }
#[no_mangle]
pub static VT_DepositVoteStats: &dyn Expected = &DepositVoteStats;
pub struct ValidatorSignWithdrawalAction;
impl Expected for ValidatorSignWithdrawalAction { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("struct ValidatorSignWithdrawalAction") } }
#[no_mangle]
pub static VT_ValidatorSignWithdrawalAction: &dyn Expected = &ValidatorSignWithdrawalAction;

#[cfg(test)]
struct Show(&'static dyn Expected);
#[cfg(test)]
impl fmt::Display for Show { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { self.0.expecting(f) } }
#[test]
fn format_contract() {
assert_eq!(format!("{}", Show(VT_Bridge2)), "struct Bridge2");
assert_eq!(format!("{:>80.0}", Show(VT_Bridge2)), "struct Bridge2");
assert_eq!(format!("{}", Show(VT_BridgeValidatorSet)), "struct BridgeValidatorSet");
assert_eq!(format!("{:>80.0}", Show(VT_BridgeValidatorSet)), "struct BridgeValidatorSet");
assert_eq!(format!("{}", Show(VT_EthEventId)), "struct EthEventId");
assert_eq!(format!("{:>80.0}", Show(VT_EthEventId)), "struct EthEventId");
assert_eq!(format!("{}", Show(VT_PendingWithdrawals)), "struct PendingWithdrawals");
assert_eq!(format!("{:>80.0}", Show(VT_PendingWithdrawals)), "struct PendingWithdrawals");
assert_eq!(format!("{}", Show(VT_TotalWithdrawal)), "struct TotalWithdrawal");
assert_eq!(format!("{:>80.0}", Show(VT_TotalWithdrawal)), "struct TotalWithdrawal");
assert_eq!(format!("{}", Show(VT_VoteEthDepositAction)), "struct VoteEthDepositAction");
assert_eq!(format!("{:>80.0}", Show(VT_VoteEthDepositAction)), "struct VoteEthDepositAction");
assert_eq!(format!("{}", Show(VT_VoteEthFinalizedValidatorSetUpdateAction)), "struct VoteEthFinalizedValidatorSetUpdateAction");
assert_eq!(format!("{:>80.0}", Show(VT_VoteEthFinalizedValidatorSetUpdateAction)), "struct VoteEthFinalizedValidatorSetUpdateAction");
assert_eq!(format!("{}", Show(VT_VoteEthFinalizedWithdrawalAction)), "struct VoteEthFinalizedWithdrawalAction");
assert_eq!(format!("{:>80.0}", Show(VT_VoteEthFinalizedWithdrawalAction)), "struct VoteEthFinalizedWithdrawalAction");
assert_eq!(format!("{}", Show(VT_BridgeEpoch)), "tuple struct BridgeEpoch");
assert_eq!(format!("{:>80.0}", Show(VT_BridgeEpoch)), "tuple struct BridgeEpoch");
assert_eq!(format!("{}", Show(VT_BridgeValidator)), "tuple struct BridgeValidator");
assert_eq!(format!("{:>80.0}", Show(VT_BridgeValidator)), "tuple struct BridgeValidator");
assert_eq!(format!("{}", Show(VT_DestinationChainId)), "tuple struct DestinationChainId");
assert_eq!(format!("{:>80.0}", Show(VT_DestinationChainId)), "tuple struct DestinationChainId");
assert_eq!(format!("{}", Show(VT_EventType)), "enum EventType");
assert_eq!(format!("{:>80.0}", Show(VT_EventType)), "enum EventType");
assert_eq!(format!("{}", Show(VT_FinishedDeposit)), "struct FinishedDeposit");
assert_eq!(format!("{:>80.0}", Show(VT_FinishedDeposit)), "struct FinishedDeposit");
assert_eq!(format!("{}", Show(VT_L1ValidatorVoteBridgeDepositAction)), "struct L1ValidatorVoteBridgeDepositAction");
assert_eq!(format!("{:>80.0}", Show(VT_L1ValidatorVoteBridgeDepositAction)), "struct L1ValidatorVoteBridgeDepositAction");
assert_eq!(format!("{}", Show(VT_DestinationAndUsd)), "struct DestinationAndUsd");
assert_eq!(format!("{:>80.0}", Show(VT_DestinationAndUsd)), "struct DestinationAndUsd");
assert_eq!(format!("{}", Show(VT_UserAndUsd)), "struct UserAndUsd");
assert_eq!(format!("{:>80.0}", Show(VT_UserAndUsd)), "struct UserAndUsd");
assert_eq!(format!("{}", Show(VT_DepositVoteStats)), "struct DepositVoteStats");
assert_eq!(format!("{:>80.0}", Show(VT_DepositVoteStats)), "struct DepositVoteStats");
assert_eq!(format!("{}", Show(VT_ValidatorSignWithdrawalAction)), "struct ValidatorSignWithdrawalAction");
assert_eq!(format!("{:>80.0}", Show(VT_ValidatorSignWithdrawalAction)), "struct ValidatorSignWithdrawalAction");
}

#[cfg(test)]
struct Limited { capacity: usize, output: String, calls: usize }
#[cfg(test)]
impl fmt::Write for Limited {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.calls += 1;
        if text.len() > self.capacity { return Err(fmt::Error); }
        self.output.push_str(text);
        Ok(())
    }
}

#[test]
fn writer_boundaries_and_errors() {
use std::fmt::Write;
let cases: &[(&'static dyn Expected, &str)] = &[
(VT_Bridge2, "struct Bridge2"),
(VT_BridgeValidatorSet, "struct BridgeValidatorSet"),
(VT_EthEventId, "struct EthEventId"),
(VT_PendingWithdrawals, "struct PendingWithdrawals"),
(VT_TotalWithdrawal, "struct TotalWithdrawal"),
(VT_VoteEthDepositAction, "struct VoteEthDepositAction"),
(VT_VoteEthFinalizedValidatorSetUpdateAction, "struct VoteEthFinalizedValidatorSetUpdateAction"),
(VT_VoteEthFinalizedWithdrawalAction, "struct VoteEthFinalizedWithdrawalAction"),
(VT_BridgeEpoch, "tuple struct BridgeEpoch"),
(VT_BridgeValidator, "tuple struct BridgeValidator"),
(VT_DestinationChainId, "tuple struct DestinationChainId"),
(VT_EventType, "enum EventType"),
(VT_FinishedDeposit, "struct FinishedDeposit"),
(VT_L1ValidatorVoteBridgeDepositAction, "struct L1ValidatorVoteBridgeDepositAction"),
(VT_DestinationAndUsd, "struct DestinationAndUsd"),
(VT_UserAndUsd, "struct UserAndUsd"),
(VT_DepositVoteStats, "struct DepositVoteStats"),
(VT_ValidatorSignWithdrawalAction, "struct ValidatorSignWithdrawalAction"),
];
for &(visitor, label) in cases {
for capacity in [0, label.len()-1, label.len(), label.len()+1] {
let mut sink = Limited {capacity, output: String::new(), calls: 0};
let result = write!(&mut sink, "{}", Show(visitor));
assert_eq!(result.is_ok(), capacity >= label.len());
assert_eq!(sink.calls, 1);
assert_eq!(sink.output, if capacity >= label.len() { label } else { "" });
}
}
}
