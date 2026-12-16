#!/usr/bin/env python3
"""Compile lib.rs with rustc 1.95.0 and verify 193 first-party staking/consensus FDE byte matches against node #115."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
BYTE_WINDOWS_JSON = REPO_ROOT / "research" / "byte-windows.json"
SOURCE_PATH = PACKET_DIR / "lib.rs"
RECORDS_PATH = PACKET_DIR / "records.json"

EXPECTED_BINARY_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
EXPECTED_BINARY_SIZE = 105_896_032

# (component, symbol_substring, start_va, end_va, label)
WINDOWS = [
    ("staking", "staking_expecting_c_validator_action", 0x292DE70, 0x292DE89, "staking CValidatorAction expecting (0x292de70)"),
    ("staking", "staking_expecting_c_validator_action", 0x44DC3B0, 0x44DC3C9, "staking CValidatorAction expecting (0x44dc3b0)"),
    ("staking", "staking_expecting_c_validator_action", 0x53D5A10, 0x53D5A29, "staking CValidatorAction expecting (0x53d5a10)"),
    ("staking", "staking_expecting_proposal_category", 0x24205B0, 0x24205C9, "staking ProposalCategory expecting (0x24205b0)"),
    ("staking", "staking_expecting_proposal_category", 0x3C4D830, 0x3C4D849, "staking ProposalCategory expecting (0x3c4d830)"),
    ("staking", "staking_expecting_proposal_category", 0x4D9C840, 0x4D9C859, "staking ProposalCategory expecting (0x4d9c840)"),
    ("staking", "staking_expecting_staking_link", 0x25EBD20, 0x25EBD39, "staking StakingLink expecting (0x25ebd20)"),
    ("staking", "staking_expecting_staking_link", 0x46DE070, 0x46DE089, "staking StakingLink expecting (0x46de070)"),
    ("staking", "staking_expecting_staking_link", 0x53D6590, 0x53D65A9, "staking StakingLink expecting (0x53d6590)"),
    ("staking", "staking_expecting_validator_l1_vote_action", 0x292D970, 0x292D989, "staking ValidatorL1VoteAction expecting (0x292d970)"),
    ("staking", "staking_expecting_validator_l1_vote_action", 0x46DDD70, 0x46DDD89, "staking ValidatorL1VoteAction expecting (0x46ddd70)"),
    ("staking", "staking_expecting_validator_l1_vote_action", 0x50D8F70, 0x50D8F89, "staking ValidatorL1VoteAction expecting (0x50d8f70)"),
    ("staking", "staking_expecting_vote_choice", 0x2420160, 0x2420179, "staking VoteChoice expecting (0x2420160)"),
    ("staking", "staking_expecting_vote_choice", 0x3C4D1F0, 0x3C4D209, "staking VoteChoice expecting (0x3c4d1f0)"),
    ("staking", "staking_expecting_vote_choice", 0x4D9C410, 0x4D9C429, "staking VoteChoice expecting (0x4d9c410)"),
    ("staking", "staking_expecting_vote_global_action", 0x292CE30, 0x292CE49, "staking VoteGlobalAction expecting (0x292ce30)"),
    ("staking", "staking_expecting_vote_global_action", 0x46DDB30, 0x46DDB49, "staking VoteGlobalAction expecting (0x46ddb30)"),
    ("staking", "staking_expecting_vote_global_action", 0x53D6370, 0x53D6389, "staking VoteGlobalAction expecting (0x53d6370)"),
    ("staking", "staking_expecting_c_deposit_action", 0x2420740, 0x2420759, "staking CDepositAction expecting (0x2420740)"),
    ("staking", "staking_expecting_c_deposit_action", 0x4451AF0, 0x4451B09, "staking CDepositAction expecting (0x4451af0)"),
    ("staking", "staking_expecting_c_deposit_action", 0x59423F0, 0x5942409, "staking CDepositAction expecting (0x59423f0)"),
    ("staking", "staking_expecting_c_deposit_action2", 0x29B06D0, 0x29B06E9, "staking CDepositAction2 expecting (0x29b06d0)"),
    ("staking", "staking_expecting_c_deposit_action2", 0x4683B90, 0x4683BA9, "staking CDepositAction2 expecting (0x4683b90)"),
    ("staking", "staking_expecting_c_deposit_action2", 0x53D60D0, 0x53D60E9, "staking CDepositAction2 expecting (0x53d60d0)"),
    ("staking", "staking_expecting_c_staking", 0x2C7D5B0, 0x2C7D5C9, "staking CStaking expecting (0x2c7d5b0)"),
    ("staking", "staking_expecting_c_staking", 0x3C4D8D0, 0x3C4D8E9, "staking CStaking expecting (0x3c4d8d0)"),
    ("staking", "staking_expecting_c_staking", 0x5616DF0, 0x5616E09, "staking CStaking expecting (0x5616df0)"),
    ("staking", "staking_expecting_c_validator_profile", 0x27732B0, 0x27732C9, "staking CValidatorProfile expecting (0x27732b0)"),
    ("staking", "staking_expecting_c_validator_profile", 0x4229890, 0x42298A9, "staking CValidatorProfile expecting (0x4229890)"),
    ("staking", "staking_expecting_c_validator_profile", 0x51AD800, 0x51AD819, "staking CValidatorProfile expecting (0x51ad800)"),
    ("staking", "staking_expecting_c_validator_stake", 0x2773610, 0x2773629, "staking CValidatorStake expecting (0x2773610)"),
    ("staking", "staking_expecting_c_validator_stake", 0x42294A0, 0x42294B9, "staking CValidatorStake expecting (0x42294a0)"),
    ("staking", "staking_expecting_c_validator_stake", 0x5942550, 0x5942569, "staking CValidatorStake expecting (0x5942550)"),
    ("staking", "staking_expecting_c_validator_stakes", 0x2773FB0, 0x2773FC9, "staking CValidatorStakes expecting (0x2773fb0)"),
    ("staking", "staking_expecting_c_validator_stakes", 0x4229730, 0x4229749, "staking CValidatorStakes expecting (0x4229730)"),
    ("staking", "staking_expecting_c_validator_stakes", 0x5942490, 0x59424A9, "staking CValidatorStakes expecting (0x5942490)"),
    ("staking", "staking_expecting_c_validator_state", 0x2C7D1D0, 0x2C7D1E9, "staking CValidatorState expecting (0x2c7d1d0)"),
    ("staking", "staking_expecting_c_validator_state", 0x3C4D0B0, 0x3C4D0C9, "staking CValidatorState expecting (0x3c4d0b0)"),
    ("staking", "staking_expecting_c_validator_state", 0x5616CD0, 0x5616CE9, "staking CValidatorState expecting (0x5616cd0)"),
    ("staking", "staking_expecting_c_withdraw_action", 0x2420940, 0x2420959, "staking CWithdrawAction expecting (0x2420940)"),
    ("staking", "staking_expecting_c_withdraw_action", 0x4452930, 0x4452949, "staking CWithdrawAction expecting (0x4452930)"),
    ("staking", "staking_expecting_c_withdraw_action", 0x53D6090, 0x53D60A9, "staking CWithdrawAction expecting (0x53d6090)"),
    ("staking", "staking_expecting_c_withdrawal", 0x2773BB0, 0x2773BC9, "staking CWithdrawal expecting (0x2773bb0)"),
    ("staking", "staking_expecting_c_withdrawal", 0x36CD4F0, 0x36CD509, "staking CWithdrawal expecting (0x36cd4f0)"),
    ("staking", "staking_expecting_c_withdrawal", 0x59422F0, 0x5942309, "staking CWithdrawal expecting (0x59422f0)"),
    ("staking", "staking_expecting_delegation", 0x2C7D2F0, 0x2C7D309, "staking Delegation expecting (0x2c7d2f0)"),
    ("staking", "staking_expecting_delegation", 0x4229810, 0x4229829, "staking Delegation expecting (0x4229810)"),
    ("staking", "staking_expecting_delegation", 0x5B09150, 0x5B09169, "staking Delegation expecting (0x5b09150)"),
    ("staking", "staking_expecting_delegations", 0x2C7D3F0, 0x2C7D409, "staking Delegations expecting (0x2c7d3f0)"),
    ("staking", "staking_expecting_delegations", 0x4229610, 0x4229629, "staking Delegations expecting (0x4229610)"),
    ("staking", "staking_expecting_delegations", 0x5B093D0, 0x5B093E9, "staking Delegations expecting (0x5b093d0)"),
    ("staking", "staking_expecting_epoch_delegation", 0x2C7D5D0, 0x2C7D5E9, "staking EpochDelegation expecting (0x2c7d5d0)"),
    ("staking", "staking_expecting_epoch_delegation", 0x4229400, 0x4229419, "staking EpochDelegation expecting (0x4229400)"),
    ("staking", "staking_expecting_epoch_delegation", 0x5B09310, 0x5B09329, "staking EpochDelegation expecting (0x5b09310)"),
    ("staking", "staking_expecting_epoch_state", 0x2773EF0, 0x2773F09, "staking EpochState expecting (0x2773ef0)"),
    ("staking", "staking_expecting_epoch_state", 0x36CD410, 0x36CD429, "staking EpochState expecting (0x36cd410)"),
    ("staking", "staking_expecting_epoch_state", 0x51ADB10, 0x51ADB29, "staking EpochState expecting (0x51adb10)"),
    ("staking", "staking_expecting_epoch_tracker", 0x2773E50, 0x2773E69, "staking EpochTracker expecting (0x2773e50)"),
    ("staking", "staking_expecting_epoch_tracker", 0x4229350, 0x4229369, "staking EpochTracker expecting (0x4229350)"),
    ("staking", "staking_expecting_epoch_tracker", 0x4D9C5B0, 0x4D9C5C9, "staking EpochTracker expecting (0x4d9c5b0)"),
    ("staking", "staking_expecting_epoch_values", 0x2773390, 0x27733A9, "staking EpochValues expecting (0x2773390)"),
    ("staking", "staking_expecting_epoch_values", 0x3C4D430, 0x3C4D449, "staking EpochValues expecting (0x3c4d430)"),
    ("staking", "staking_expecting_epoch_values", 0x5B092B0, 0x5B092C9, "staking EpochValues expecting (0x5b092b0)"),
    ("staking", "staking_expecting_force_increase_epoch_action", 0x2420060, 0x2420079, "staking ForceIncreaseEpochAction expecting (0x2420060)"),
    ("staking", "staking_expecting_force_increase_epoch_action", 0x41FEB90, 0x41FEBA9, "staking ForceIncreaseEpochAction expecting (0x41feb90)"),
    ("staking", "staking_expecting_force_increase_epoch_action", 0x53D6650, 0x53D6669, "staking ForceIncreaseEpochAction expecting (0x53d6650)"),
    ("staking", "staking_expecting_gov_propose_action", 0x2420650, 0x2420669, "staking GovProposeAction expecting (0x2420650)"),
    ("staking", "staking_expecting_gov_propose_action", 0x4453D30, 0x4453D49, "staking GovProposeAction expecting (0x4453d30)"),
    ("staking", "staking_expecting_gov_propose_action", 0x59423D0, 0x59423E9, "staking GovProposeAction expecting (0x59423d0)"),
    ("staking", "staking_expecting_gov_vote_action", 0x24207E0, 0x24207F9, "staking GovVoteAction expecting (0x24207e0)"),
    ("staking", "staking_expecting_gov_vote_action", 0x4450D40, 0x4450D59, "staking GovVoteAction expecting (0x4450d40)"),
    ("staking", "staking_expecting_gov_vote_action", 0x5942850, 0x5942869, "staking GovVoteAction expecting (0x5942850)"),
    ("staking", "staking_expecting_l1_vote_stakes", 0x2D4A1E0, 0x2D4A1F9, "staking L1VoteStakes expecting (0x2d4a1e0)"),
    ("staking", "staking_expecting_l1_vote_stakes", 0x42290E0, 0x42290F9, "staking L1VoteStakes expecting (0x42290e0)"),
    ("staking", "staking_expecting_l1_vote_stakes", 0x59422B0, 0x59422C9, "staking L1VoteStakes expecting (0x59422b0)"),
    ("staking", "staking_expecting_link_staking_user_action", 0x2D4A870, 0x2D4A889, "staking LinkStakingUserAction expecting (0x2d4a870)"),
    ("staking", "staking_expecting_link_staking_user_action", 0x445A010, 0x445A029, "staking LinkStakingUserAction expecting (0x445a010)"),
    ("staking", "staking_expecting_link_staking_user_action", 0x5942530, 0x5942549, "staking LinkStakingUserAction expecting (0x5942530)"),
    ("staking", "staking_expecting_proposal", 0x2420550, 0x2420569, "staking Proposal expecting (0x2420550)"),
    ("staking", "staking_expecting_proposal", 0x3C4D530, 0x3C4D549, "staking Proposal expecting (0x3c4d530)"),
    ("staking", "staking_expecting_proposal", 0x4D9C820, 0x4D9C839, "staking Proposal expecting (0x4d9c820)"),
    ("staking", "staking_expecting_register_validator_action", 0x2D4A730, 0x2D4A749, "staking RegisterValidatorAction expecting (0x2d4a730)"),
    ("staking", "staking_expecting_register_validator_action", 0x445E4A0, 0x445E4B9, "staking RegisterValidatorAction expecting (0x445e4a0)"),
    ("staking", "staking_expecting_register_validator_action", 0x5942270, 0x5942289, "staking RegisterValidatorAction expecting (0x5942270)"),
    ("staking", "staking_expecting_retired_signer", 0x2C7D510, 0x2C7D529, "staking RetiredSigner expecting (0x2c7d510)"),
    ("staking", "staking_expecting_retired_signer", 0x3C4D310, 0x3C4D329, "staking RetiredSigner expecting (0x3c4d310)"),
    ("staking", "staking_expecting_retired_signer", 0x5616970, 0x5616989, "staking RetiredSigner expecting (0x5616970)"),
    ("staking", "staking_expecting_staking", 0x2774050, 0x2774069, "staking Staking expecting (0x2774050)"),
    ("staking", "staking_expecting_staking", 0x36CD330, 0x36CD349, "staking Staking expecting (0x36cd330)"),
    ("staking", "staking_expecting_staking", 0x51AD600, 0x51AD619, "staking Staking expecting (0x51ad600)"),
    ("staking", "staking_expecting_staking_link_disable_trading_user_action", 0x2D4A180, 0x2D4A199, "staking StakingLinkDisableTradingUserAction expecting (0x2d4a180)"),
    ("staking", "staking_expecting_staking_link_disable_trading_user_action", 0x4466890, 0x44668A9, "staking StakingLinkDisableTradingUserAction expecting (0x4466890)"),
    ("staking", "staking_expecting_staking_link_disable_trading_user_action", 0x5941CD0, 0x5941CE9, "staking StakingLinkDisableTradingUserAction expecting (0x5941cd0)"),
    ("staking", "staking_expecting_staking_link_tracker", 0x25EB980, 0x25EB999, "staking StakingLinkTracker expecting (0x25eb980)"),
    ("staking", "staking_expecting_staking_link_tracker", 0x46DDD50, 0x46DDD69, "staking StakingLinkTracker expecting (0x46ddd50)"),
    ("staking", "staking_expecting_staking_link_tracker", 0x53D5870, 0x53D5889, "staking StakingLinkTracker expecting (0x53d5870)"),
    ("staking", "staking_expecting_token_delegate_action", 0x2420510, 0x2420529, "staking TokenDelegateAction expecting (0x2420510)"),
    ("staking", "staking_expecting_token_delegate_action", 0x4456350, 0x4456369, "staking TokenDelegateAction expecting (0x4456350)"),
    ("staking", "staking_expecting_token_delegate_action", 0x53D6850, 0x53D6869, "staking TokenDelegateAction expecting (0x53d6850)"),
    ("staking", "staking_expecting_validator_l1_vote_tracker", 0x27737B0, 0x27737C9, "staking ValidatorL1VoteTracker expecting (0x27737b0)"),
    ("staking", "staking_expecting_validator_l1_vote_tracker", 0x36CD170, 0x36CD189, "staking ValidatorL1VoteTracker expecting (0x36cd170)"),
    ("staking", "staking_expecting_validator_l1_vote_tracker", 0x51ADD90, 0x51ADDA9, "staking ValidatorL1VoteTracker expecting (0x51add90)"),
    ("staking", "staking_expecting_validator_state", 0x2773590, 0x27735A9, "staking ValidatorState expecting (0x2773590)"),
    ("staking", "staking_expecting_validator_state", 0x2C7CFB0, 0x2C7CFC9, "staking ValidatorState expecting (0x2c7cfb0)"),
    ("staking", "staking_expecting_validator_state", 0x36CD250, 0x36CD269, "staking ValidatorState expecting (0x36cd250)"),
    ("staking", "staking_expecting_validator_state", 0x4229710, 0x4229729, "staking ValidatorState expecting (0x4229710)"),
    ("staking", "staking_expecting_validator_state", 0x51AD3B0, 0x51AD3C9, "staking ValidatorState expecting (0x51ad3b0)"),
    ("staking", "staking_expecting_validator_state", 0x5B09530, 0x5B09549, "staking ValidatorState expecting (0x5b09530)"),
    ("staking", "staking_expecting_vote", 0x2420920, 0x2420939, "staking Vote expecting (0x2420920)"),
    ("staking", "staking_expecting_vote", 0x3C4D150, 0x3C4D169, "staking Vote expecting (0x3c4d150)"),
    ("staking", "staking_expecting_vote", 0x4D9C4B0, 0x4D9C4C9, "staking Vote expecting (0x4d9c4b0)"),
    ("staking", "staking_expecting_c_validator_action_change_profile", 0x292DB50, 0x292DB69, "staking CValidatorAction::ChangeProfile expecting (0x292db50)"),
    ("staking", "staking_expecting_c_validator_action_change_profile", 0x44DC8F0, 0x44DC909, "staking CValidatorAction::ChangeProfile expecting (0x44dc8f0)"),
    ("staking", "staking_expecting_c_validator_action_change_profile", 0x53D6170, 0x53D6189, "staking CValidatorAction::ChangeProfile expecting (0x53d6170)"),
    ("staking", "staking_expecting_c_validator_action_register", 0x292DB30, 0x292DB49, "staking CValidatorAction::Register expecting (0x292db30)"),
    ("staking", "staking_expecting_c_validator_action_register", 0x44DCBD0, 0x44DCBE9, "staking CValidatorAction::Register expecting (0x44dcbd0)"),
    ("staking", "staking_expecting_c_validator_action_register", 0x53D69F0, 0x53D6A09, "staking CValidatorAction::Register expecting (0x53d69f0)"),
    ("staking", "staking_expecting_staking_link_requested", 0x25EB6C0, 0x25EB6D9, "staking StakingLink::Requested expecting (0x25eb6c0)"),
    ("staking", "staking_expecting_staking_link_requested", 0x46DDC10, 0x46DDC29, "staking StakingLink::Requested expecting (0x46ddc10)"),
    ("staking", "staking_expecting_staking_link_requested", 0x53D69D0, 0x53D69E9, "staking StakingLink::Requested expecting (0x53d69d0)"),
    ("staking", "staking_expecting_staking_link_staking_user", 0x25EB5D0, 0x25EB5E9, "staking StakingLink::StakingUser expecting (0x25eb5d0)"),
    ("staking", "staking_expecting_staking_link_staking_user", 0x46DE3D0, 0x46DE3E9, "staking StakingLink::StakingUser expecting (0x46de3d0)"),
    ("staking", "staking_expecting_staking_link_staking_user", 0x53D6290, 0x53D62A9, "staking StakingLink::StakingUser expecting (0x53d6290)"),
    ("staking", "staking_expecting_staking_link_trading_user", 0x25EB860, 0x25EB879, "staking StakingLink::TradingUser expecting (0x25eb860)"),
    ("staking", "staking_expecting_staking_link_trading_user", 0x46DE0F0, 0x46DE109, "staking StakingLink::TradingUser expecting (0x46de0f0)"),
    ("staking", "staking_expecting_staking_link_trading_user", 0x53D65F0, 0x53D6609, "staking StakingLink::TradingUser expecting (0x53d65f0)"),
    ("staking", "staking_expecting_vote_global_action_c_validator", 0x292D790, 0x292D7A9, "staking VoteGlobalAction::CValidator expecting (0x292d790)"),
    ("staking", "staking_expecting_vote_global_action_c_validator", 0x46DD990, 0x46DD9A9, "staking VoteGlobalAction::CValidator expecting (0x46dd990)"),
    ("staking", "staking_expecting_vote_global_action_c_validator", 0x53D6870, 0x53D6889, "staking VoteGlobalAction::CValidator expecting (0x53d6870)"),
    ("staking", "staking_expecting_vote_global_action_modify_c_staking_change_signer_delays", 0x292DB10, 0x292DB29, "staking VoteGlobalAction::ModifyCStakingChangeSignerDelays expecting (0x292db10)"),
    ("staking", "staking_expecting_vote_global_action_modify_c_staking_change_signer_delays", 0x46DDB10, 0x46DDB29, "staking VoteGlobalAction::ModifyCStakingChangeSignerDelays expecting (0x46ddb10)"),
    ("staking", "staking_expecting_vote_global_action_modify_c_staking_change_signer_delays", 0x53D5BF0, 0x53D5C09, "staking VoteGlobalAction::ModifyCStakingChangeSignerDelays expecting (0x53d5bf0)"),
    ("staking", "staking_expecting_vote_global_action_modify_c_staking_periods", 0x292CDF0, 0x292CE09, "staking VoteGlobalAction::ModifyCStakingPeriods expecting (0x292cdf0)"),
    ("staking", "staking_expecting_vote_global_action_modify_c_staking_periods", 0x46DE410, 0x46DE429, "staking VoteGlobalAction::ModifyCStakingPeriods expecting (0x46de410)"),
    ("staking", "staking_expecting_vote_global_action_modify_c_staking_periods", 0x53D60F0, 0x53D6109, "staking VoteGlobalAction::ModifyCStakingPeriods expecting (0x53d60f0)"),
    ("staking", "staking_expecting_vote_global_action_unjail_signer", 0x292DC70, 0x292DC89, "staking VoteGlobalAction::UnjailSigner expecting (0x292dc70)"),
    ("staking", "staking_expecting_vote_global_action_unjail_signer", 0x46DDDF0, 0x46DDE09, "staking VoteGlobalAction::UnjailSigner expecting (0x46dddf0)"),
    ("staking", "staking_expecting_vote_global_action_unjail_signer", 0x53D5E50, 0x53D5E69, "staking VoteGlobalAction::UnjailSigner expecting (0x53d5e50)"),
    ("staking", "staking_expecting_c_signer", 0x2420820, 0x2420839, "staking CSigner expecting (0x2420820)"),
    ("staking", "staking_expecting_c_signer", 0x4229650, 0x4229669, "staking CSigner expecting (0x4229650)"),
    ("staking", "staking_expecting_c_signer", 0x53D5FF0, 0x53D6009, "staking CSigner expecting (0x53d5ff0)"),
    ("staking", "staking_expecting_c_validator", 0x24204B0, 0x24204C9, "staking CValidator expecting (0x24204b0)"),
    ("staking", "staking_expecting_c_validator", 0x4229870, 0x4229889, "staking CValidator expecting (0x4229870)"),
    ("staking", "staking_expecting_c_validator", 0x53D6830, 0x53D6849, "staking CValidator expecting (0x53d6830)"),
    ("staking", "staking_expecting_l1_validator_stakes", 0x2D4A770, 0x2D4A789, "staking L1ValidatorStakes expecting (0x2d4a770)"),
    ("staking", "staking_expecting_l1_validator_stakes", 0x4228F50, 0x4228F69, "staking L1ValidatorStakes expecting (0x4228f50)"),
    ("staking", "staking_expecting_l1_validator_stakes", 0x5941CB0, 0x5941CC9, "staking L1ValidatorStakes expecting (0x5941cb0)"),
    ("staking", "staking_expecting_vote_tracker", 0x26A1550, 0x26A1569, "staking VoteTracker expecting (0x26a1550)"),
    ("staking", "staking_expecting_vote_tracker", 0x3F146B0, 0x3F146C9, "staking VoteTracker expecting (0x3f146b0)"),
    ("staking", "staking_expecting_vote_tracker", 0x57D19D0, 0x57D19E9, "staking VoteTracker expecting (0x57d19d0)"),
    ("staking", "staking_expecting_vote_weight", 0x2420080, 0x2420099, "staking VoteWeight expecting (0x2420080)"),
    ("staking", "staking_expecting_vote_weight", 0x3C4D4F0, 0x3C4D509, "staking VoteWeight expecting (0x3c4d4f0)"),
    ("staking", "staking_expecting_vote_weight", 0x4D9C940, 0x4D9C959, "staking VoteWeight expecting (0x4d9c940)"),
    ("staking", "staking_expecting_vote_global_action_disable_c_validator", 0x292CB10, 0x292CB29, "staking VoteGlobalAction::DisableCValidator expecting (0x292cb10)"),
    ("staking", "staking_expecting_vote_global_action_disable_c_validator", 0x46DDC30, 0x46DDC49, "staking VoteGlobalAction::DisableCValidator expecting (0x46ddc30)"),
    ("staking", "staking_expecting_vote_global_action_disable_c_validator", 0x53D5DD0, 0x53D5DE9, "staking VoteGlobalAction::DisableCValidator expecting (0x53d5dd0)"),
    ("staking", "staking_expecting_vote_global_action_disable_node_ip", 0x292CC50, 0x292CC69, "staking VoteGlobalAction::DisableNodeIp expecting (0x292cc50)"),
    ("staking", "staking_expecting_vote_global_action_disable_node_ip", 0x46DDD30, 0x46DDD49, "staking VoteGlobalAction::DisableNodeIp expecting (0x46ddd30)"),
    ("staking", "staking_expecting_vote_global_action_disable_node_ip", 0x53D58D0, 0x53D58E9, "staking VoteGlobalAction::DisableNodeIp expecting (0x53d58d0)"),
    ("staking", "staking_expecting_claim_rewards_action", 0x26A18D0, 0x26A18E9, "staking ClaimRewardsAction expecting (0x26a18d0)"),
    ("staking", "staking_expecting_claim_rewards_action", 0x3F146D0, 0x3F146E9, "staking ClaimRewardsAction expecting (0x3f146d0)"),
    ("staking", "staking_expecting_claim_rewards_action", 0x4E39720, 0x4E39739, "staking ClaimRewardsAction expecting (0x4e39720)"),
    ("consensus", "consensus_expecting_no_voter", 0x2773C50, 0x2773C69, "consensus NoVoter expecting (0x2773c50)"),
    ("consensus", "consensus_expecting_no_voter", 0x42296D0, 0x42296E9, "consensus NoVoter expecting (0x42296d0)"),
    ("consensus", "consensus_expecting_no_voter", 0x5942150, 0x5942169, "consensus NoVoter expecting (0x5942150)"),
    ("consensus", "consensus_expecting_build_block_context", 0x29B0530, 0x29B0549, "consensus BuildBlockContext expecting (0x29b0530)"),
    ("consensus", "consensus_expecting_build_block_context", 0x43512C0, 0x43512D9, "consensus BuildBlockContext expecting (0x43512c0)"),
    ("consensus", "consensus_expecting_build_block_context", 0x5616930, 0x5616949, "consensus BuildBlockContext expecting (0x5616930)"),
    ("consensus", "consensus_expecting_heartbeat_jailing_config", 0x5A2F1B0, 0x5A2F1C9, "consensus HeartbeatJailingConfig expecting (0x5a2f1b0)"),
    ("consensus", "consensus_expecting_make_quorum_state", 0x2773810, 0x2773829, "consensus MakeQuorumState expecting (0x2773810)"),
    ("consensus", "consensus_expecting_make_quorum_state", 0x4229630, 0x4229649, "consensus MakeQuorumState expecting (0x4229630)"),
    ("consensus", "consensus_expecting_make_quorum_state", 0x5B09270, 0x5B09289, "consensus MakeQuorumState expecting (0x5b09270)"),
    ("consensus", "consensus_expecting_mempool", 0x2773B30, 0x2773B49, "consensus Mempool expecting (0x2773b30)"),
    ("consensus", "consensus_expecting_mempool", 0x4229500, 0x4229519, "consensus Mempool expecting (0x4229500)"),
    ("consensus", "consensus_expecting_mempool", 0x51AD920, 0x51AD939, "consensus Mempool expecting (0x51ad920)"),
    ("consensus", "consensus_expecting_validator_config", 0x2C7D450, 0x2C7D469, "consensus ValidatorConfig expecting (0x2c7d450)"),
    ("consensus", "consensus_expecting_validator_config", 0x59427B0, 0x59427C9, "consensus ValidatorConfig expecting (0x59427b0)"),
    ("consensus", "consensus_expecting_validator_hard_policy", 0x27740D0, 0x27740E9, "consensus ValidatorHardPolicy expecting (0x27740d0)"),
    ("consensus", "consensus_expecting_validator_hard_policy", 0x4229240, 0x4229259, "consensus ValidatorHardPolicy expecting (0x4229240)"),
    ("consensus", "consensus_expecting_validator_hard_policy", 0x5941CF0, 0x5941D09, "consensus ValidatorHardPolicy expecting (0x5941cf0)"),
    ("consensus", "consensus_expecting_validator_l1_status_action", 0x2C7D470, 0x2C7D489, "consensus ValidatorL1StatusAction expecting (0x2c7d470)"),
    ("consensus", "consensus_expecting_validator_l1_status_action", 0x3BDD8D0, 0x3BDD8E9, "consensus ValidatorL1StatusAction expecting (0x3bdd8d0)"),
    ("consensus", "consensus_expecting_validator_l1_status_action", 0x5942370, 0x5942389, "consensus ValidatorL1StatusAction expecting (0x5942370)"),
    ("consensus", "consensus_expecting_cold_hard_voter", 0x24207A0, 0x24207B9, "consensus ColdHardVoter expecting (0x24207a0)"),
    ("consensus", "consensus_expecting_cold_hard_voter", 0x4229950, 0x4229969, "consensus ColdHardVoter expecting (0x4229950)"),
    ("consensus", "consensus_expecting_cold_hard_voter", 0x53D6130, 0x53D6149, "consensus ColdHardVoter expecting (0x53d6130)"),
    ("consensus", "consensus_expecting_n_rounds", 0x2D4A750, 0x2D4A769, "consensus NRounds expecting (0x2d4a750)"),
    ("consensus", "consensus_expecting_n_rounds", 0x452A1C0, 0x452A1D9, "consensus NRounds expecting (0x452a1c0)"),
    ("consensus", "consensus_expecting_n_rounds", 0x53D64D0, 0x53D64E9, "consensus NRounds expecting (0x53d64d0)"),
    ("consensus", "consensus_expecting_round", 0x2D4A040, 0x2D4A059, "consensus Round expecting (0x2d4a040)"),
    ("consensus", "consensus_expecting_round", 0x452A0A0, 0x452A0B9, "consensus Round expecting (0x452a0a0)"),
    ("consensus", "consensus_expecting_round", 0x53D61B0, 0x53D61C9, "consensus Round expecting (0x53d61b0)"),
    ("consensus", "consensus_expecting_validator", 0x57D18D0, 0x57D18E9, "consensus Validator expecting (0x57d18d0)"),
]


def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 512) <= value <= (1 << 512):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_path(BINARY_PATH, "binary path")
    _exact_path(BYTE_WINDOWS_JSON, "byte windows json")
    _exact_str(EXPECTED_BINARY_SHA256, "expected binary sha256")
    _exact_int(EXPECTED_BINARY_SIZE, "expected binary size", 1 << 512, -(1 << 512))
    _exact_path(FDE_TSV, "fde tsv")
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(REPO_ROOT, "repo root")
    _exact_path(SOURCE_PATH, "source path")
    _exact_list(WINDOWS, "windows")
    _exact_pinned(WINDOWS, "windows")

def parse_elf_sections(blob: bytes) -> list[tuple[int, str, int, int, int, int, int, int]]:
    _exact_image_data(blob, "blob")
    e_shoff = struct.unpack_from("<Q", blob, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", blob, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", blob, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", blob, 0x3E)[0]
    shstr_off = struct.unpack_from("<Q", blob, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    out = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, _sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info = (
            struct.unpack_from("<IIQQQQII", blob, off)
        )
        end = blob.find(b"\0", shstr_off + sh_name)
        name = blob[shstr_off + sh_name : end].decode("latin1")
        out.append((i, name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info))
    return out


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    if not FDE_TSV.exists():
        return fdes
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        fh.readline()
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                s = int(parts[0], 16) if parts[0].startswith("0x") else int(parts[0])
                e = int(parts[1], 16) if parts[1].startswith("0x") else int(parts[1])
                fdes[s] = e
    return fdes


def load_registered_windows() -> list[tuple[int, int, str, bool]]:
    if not BYTE_WINDOWS_JSON.exists():
        return []
    bw = json.loads(BYTE_WINDOWS_JSON.read_text(encoding="utf-8"))
    return [
        (int(w["start"]), int(w["end"]), str(w.get("id", "?")), "dependency" in w)
        for w in bw.get("windows", [])
    ]


def compile_object() -> tuple[bytes, str]:
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory(prefix="re008-byte-match-") as tmpdir:
        obj_path = Path(tmpdir) / "consensus_staking_bytes.o"
        subprocess.run(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-type=rlib",
                "--crate-name=consensus_staking_byte_matches",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "--emit=obj",
                "-o",
                str(obj_path),
                str(SOURCE_PATH),
            ],
            check=True,
        )
        return obj_path.read_bytes(), ver


def extract_compiled_symbols(obj: bytes) -> list[tuple[str, bytes, list[int]]]:
    _exact_image_data(obj, "obj")
    secs = parse_elf_sections(obj)
    symtab = [s for s in secs if s[2] == 2][0]
    strtab = secs[symtab[6]]
    relas_by_sec: dict[int, list[int]] = {}
    for s in secs:
        if s[2] == 4:
            relas_by_sec[s[7]] = [
                struct.unpack_from("<Q", obj, o)[0]
                for o in range(s[4], s[4] + s[5], 24)
            ]
    out = []
    for o in range(symtab[4], symtab[4] + symtab[5], 24):
        st_name, _st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", obj, o
        )
        if st_size == 0 or st_shndx >= len(secs):
            continue
        end = obj.find(b"\0", strtab[4] + st_name)
        name = obj[strtab[4] + st_name : end].decode("latin1")
        sec = secs[st_shndx]
        code = obj[sec[4] + st_value : sec[4] + st_value + st_size]
        rels = sorted(
            r_off - st_value
            for r_off in relas_by_sec.get(st_shndx, [])
            if st_value <= r_off < st_value + st_size
        )
        out.append((name, code, rels))
    return out


def match_symbol(
    syms: list[tuple[str, bytes, list[int]]], needle: str
) -> tuple[str, bytes, list[int]]:
    if type(syms) not in (list, tuple):
        raise ValueError("syms must be an exact list or tuple")
    _exact_str(needle, "needle")
    token = f"{len(needle)}{needle}17h"
    matches = [s for s in syms if token in s[0]]
    if len(matches) != 1:
        raise ValueError(
            f"expected 1 symbol matching {token!r}, found {len(matches)}: {[m[0] for m in matches]}"
        )
    return matches[0]


def build_records(hl_data: bytes) -> dict[str, object]:
    _exact_image_data(hl_data, "hl_data")
    hl_secs = {s[1]: s for s in parse_elf_sections(hl_data)}
    t_addr, t_off = hl_secs[".text"][3], hl_secs[".text"][4]
    fde_map = load_fde_map()
    reg_windows = load_registered_windows()
    obj_bytes, rustc_version = compile_object()
    syms = extract_compiled_symbols(obj_bytes)

    rows = []
    seen_ranges: list[tuple[int, int]] = []
    for comp, sym_needle, start_va, end_va, label in WINDOWS:
        if fde_map and fde_map.get(start_va) != end_va:
            raise ValueError(
                f"FDE mismatch for {label}: index has {fde_map.get(start_va)}, expected 0x{end_va:x}"
            )
        for rs, re_, rid, is_dep in reg_windows:
            if start_va < re_ and rs < end_va:
                if is_dep or (start_va, end_va) != (rs, re_):
                    raise ValueError(f"Window {label} overlaps research/byte-windows.json entry {rid}")
        for ps, pe in seen_ranges:
            if start_va < pe and ps < end_va:
                raise ValueError(f"Internal overlap for {label} (0x{start_va:x}..0x{end_va:x})")
        seen_ranges.append((start_va, end_va))

        _sym_name, compiled, rels = match_symbol(syms, sym_needle)
        target = hl_data[t_off + (start_va - t_addr) : t_off + (end_va - t_addr)]
        if len(compiled) != len(target):
            raise ValueError(
                f"length mismatch for {label}: compiled={len(compiled)} target={len(target)}"
            )
        mask = bytearray(len(compiled))
        for r_off in rels:
            for k in range(4):
                if r_off + k < len(mask):
                    mask[r_off + k] = 1
        mismatches = [
            i for i in range(len(compiled)) if not mask[i] and compiled[i] != target[i]
        ]
        if mismatches:
            raise ValueError(f"non-relocation mismatches for {label}: {mismatches[:8]}")
        raw_equal = sum(1 for a, b in zip(compiled, target) if a == b)
        rows.append(
            {
                "component": comp,
                "label": label,
                "symbol_key": sym_needle,
                "start_va": f"0x{start_va:x}",
                "end_va": f"0x{end_va:x}",
                "size": len(target),
                "raw_equal_bytes": raw_equal,
                "relocation_offsets": rels,
                "relocation_qualified": True,
                "target_sha256": hashlib.sha256(target).hexdigest(),
                "compiled_sha256": hashlib.sha256(compiled).hexdigest(),
            }
        )

    return {
        "schema_version": 1,
        "work_item": "RE-008-node115-consensus-staking-byte-matches",
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "size": len(hl_data),
            "sha256": hashlib.sha256(hl_data).hexdigest(),
        },
        "source_sha256": hashlib.sha256(SOURCE_PATH.read_bytes()).hexdigest(),
        "rustc_version": rustc_version,
        "summary": {
            "windows": len(rows),
            "total_bytes": sum(r["size"] for r in rows),
            "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in rows),
            "staking_windows": sum(1 for r in rows if r["component"] == "staking"),
            "staking_bytes": sum(r["size"] for r in rows if r["component"] == "staking"),
            "consensus_windows": sum(1 for r in rows if r["component"] == "consensus"),
            "consensus_bytes": sum(r["size"] for r in rows if r["component"] == "consensus"),
        },
        "windows": rows,
    }


def verify_records(records: dict[str, object], hl_data: bytes, rebuild: bool = True) -> None:
    _exact_dict(records, "records")
    _exact_image_data(hl_data, "hl_data")
    _exact_bool(rebuild, "rebuild")
    tb = records["target_binary"]
    if tb["sha256"] != EXPECTED_BINARY_SHA256 or tb["size"] != EXPECTED_BINARY_SIZE:
        raise ValueError("target_binary metadata mismatch")
    if hashlib.sha256(hl_data).hexdigest() != EXPECTED_BINARY_SHA256:
        raise ValueError("on-disk binary SHA-256 mismatch")
    if records["source_sha256"] != hashlib.sha256(SOURCE_PATH.read_bytes()).hexdigest():
        raise ValueError("source_sha256 mismatch")

    rows = records["windows"]
    if len(rows) != len(WINDOWS):
        raise ValueError(f"expected {len(WINDOWS)} windows, got {len(rows)}")
    seen = set()
    for r in rows:
        key = (r["start_va"], r["end_va"])
        if key in seen:
            raise ValueError(f"duplicate window {key}")
        seen.add(key)

    if rebuild:
        rebuilt = build_records(hl_data)
        if rebuilt["windows"] != records["windows"] or rebuilt["summary"] != records["summary"]:
            raise ValueError("rebuilt compiled-byte records diverge from committed records.json")
    else:
        hl_secs = {s[1]: s for s in parse_elf_sections(hl_data)}
        t_addr, t_off = hl_secs[".text"][3], hl_secs[".text"][4]
        for r in rows:
            s_va = int(r["start_va"], 16)
            e_va = int(r["end_va"], 16)
            target = hl_data[t_off + (s_va - t_addr) : t_off + (e_va - t_addr)]
            if len(target) != r["size"] or hashlib.sha256(target).hexdigest() != r["target_sha256"]:
                raise ValueError(f"target bytes mismatch for {r['label']}")
            if not r["relocation_qualified"]:
                raise ValueError(f"window not relocation-qualified: {r['label']}")


def run_negative_controls(records: dict[str, object], hl_data: bytes) -> int:
    _exact_dict(records, "records")
    _exact_image_data(hl_data, "hl_data")
    mutations = []

    m1 = copy.deepcopy(records)
    m1["source_sha256"] = "0" * 64
    mutations.append(("corrupted_source_sha256", m1))

    m2 = copy.deepcopy(records)
    m2["windows"][0]["target_sha256"] = "f" * 64
    mutations.append(("corrupted_target_sha256", m2))

    m3 = copy.deepcopy(records)
    m3["windows"][0]["relocation_qualified"] = False
    mutations.append(("relocation_qualified_false", m3))

    m4 = copy.deepcopy(records)
    m4["windows"][1] = copy.deepcopy(m4["windows"][0])
    mutations.append(("duplicate_window", m4))

    for name, mutated in mutations:
        try:
            verify_records(mutated, hl_data, rebuild=False)
        except ValueError:
            continue
        raise AssertionError(f"negative control {name} was unexpectedly accepted")
    return len(mutations)


def main() -> int:
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Compile and write records.json")
    parser.add_argument("--self-test", action="store_true", help="Run negative controls")
    args = parser.parse_args()

    hl_data = BINARY_PATH.read_bytes()
    if args.write:
        records = build_records(hl_data)
        RECORDS_PATH.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
        verify_records(records, hl_data, rebuild=False)
    else:
        records = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        verify_records(records, hl_data, rebuild=True)

    neg = run_negative_controls(records, hl_data) if args.self_test else 0
    s = records["summary"]
    print(
        f"RE-008-node115-consensus-staking-byte-matches verified: "
        f"{s['windows']}/{s['windows']} relocation-qualified windows, "
        f"{s['total_bytes']} B ({s['raw_equal_bytes']} raw-equal), "
        f"staking={s['staking_windows']}w/{s['staking_bytes']}B, "
        f"consensus={s['consensus_windows']}w/{s['consensus_bytes']}B"
        + (f", {neg}/{neg} negative controls rejected." if args.self_test else ".")
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
