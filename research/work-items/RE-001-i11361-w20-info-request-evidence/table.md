# 55-request table

Reference: `e32cc41f1576485e55ccdba707da6d3eed46713e`. All addresses are unrebased #115 ELF VAs.

Layout evidence is **partial physical reply layout**, not proof of complete JSON schemas. The JSON file retains exact payload-load instructions, bytes, FDE bounds and hashes. Reader addresses use the prior +0xb00 proximity heuristic; missing readers mean unknown. HTTP status is a static branch classification, subject to gates and helper errors.

| # | Request | Handler arm / poll | Reply index / wrapper → direct callees / literal arguments | State reader candidates | hl-node integration |
|---:|---|---|---|---|---|
| 0 | fileSnapshot | 0x2973998 / 0x297dfe0 | 0 / 0x2efb430 → no non-common direct callee; no local literal arguments recovered; partial | 0x273bd20 | 500 unsupported; localhost access gate applies |
| 1 | webData2 | 0x29761c8 / 0x297dac0 | 1 / 0x2efce50 → 0x2f13180; clearinghouseState, leadingVaults, totalVaultEquity, openOrders, cumLedger, serverTime, isVault, user, optOutOfSpotDusting; partial | unknown | 500 unsupported; normal request/access gates apply |
| 2 | webData3 | 0x2976086 / 0x297ed90 | 2 / 0x2ef58e0 → 0x2f134b0; userState, perpDexStates; partial | 0x2b807f0 | 500 unsupported; normal request/access gates apply |
| 3 | meta | 0x297611a / 0x297e5d0 | 3 / 0x2efda40 → 0x2f18910; universe, marginTables, collateralToken; partial | 0x297b760 | 500 unsupported; normal request/access gates apply |
| 4 | spotMeta | 0x2975e67 / 0x297de10 | 5 / 0x2ef5c90 → 0x2f190f0; universe, tokens; partial | 0x2667140 | 200 local-state branch; not synchronized-state equivalence; normal request/access gates apply |
| 5 | outcomeMeta | 0x2976327 / synchronous | 6 / 0x2efecb0 → 0x2f16a00; outcomes, questions, deployers, feeScale; partial | unknown | 500 unsupported; normal request/access gates apply |
| 6 | outcomeDeployerLimits | 0x29763fa / 0x2981220 | 7 / 0x2efd690 → 0x2f170f0; nDailyOutcomesRemaining, nActiveOutcomesRemaining; partial | unknown | 500 unsupported; normal request/access gates apply |
| 7 | clearinghouseState | 0x2976166 / 0x2981e20 | 8 / 0x2efa180 → 0x2f13fb0; marginSummary, crossMarginSummary, crossMaintenanceMarginUsed, withdrawable, time; partial | 0x297bb50 | 200 local-state branch; not synchronized-state equivalence; requires nonempty perps markets; otherwise 500; helper may refuse |
| 8 | spotClearinghouseState | 0x29764d8 / 0x2982930 | 9 / 0x2efe550 → 0x2f0eb30; portfolioMarginEnabled, balances, evmEscrows, portfolioMarginRatio, tokenToPortfolioBorrowRatio, tokenToPortfolioSupplyRatio, tokenToAvailableAfterMaintenance; partial | 0x296a390 | 200 local-state branch; not synchronized-state equivalence; helper may refuse |
| 9 | openOrders | 0x2975f58 / 0x297f8c0 | 10 / 0x2efe900 → 0x2eaeea0; no local literal arguments recovered; partial | 0x297ae90 | 200 local-state branch; not synchronized-state equivalence; helper may refuse |
| 10 | exchangeStatus | 0x29764a8 / 0x297e1b0 | 11 / 0x2eff8a0 → 0x2f06da0; specialStatuses, time; partial | 0x2b7c760 | 200 local-state branch; not synchronized-state equivalence; normal request/access gates apply |
| 11 | frontendOpenOrders | 0x2975dcd / 0x2982cc0 | 12 / 0x2efc340 → 0x2ead460; no local literal arguments recovered; partial | unknown | 200 local-state branch; not synchronized-state equivalence; helper may refuse |
| 12 | activeAssetData | 0x2975ecf / 0x29819f0 | 13 / 0x2eff4f0 → 0x2f13e00; user, coin, leverage, maxTradeSzs, availableToTrade, markPx; partial | unknown | 500 unsupported; normal request/access gates apply |
| 13 | maxMarketOrderNtls | 0x29763cf / synchronous | 14 / 0x2ef6820 → 0x2eb1920; no local literal arguments recovered; partial | no state operand in arm | 200 constant response; normal request/access gates apply |
| 14 | vaultSummaries | 0x2975b46 / 0x2969340 | 15 / 0x2ef7330 → 0x2eb9880; no local literal arguments recovered; partial | unknown | 500 unsupported; normal request/access gates apply |
| 15 | userVaultEquities | 0x29760d0 / 0x297eff0 | 16 / 0x2ef8d60 → 0x2ead5a0; no local literal arguments recovered; partial | unknown | 500 unsupported; normal request/access gates apply |
| 16 | leadingVaults | 0x2975acc / 0x297d070 | 17 / 0x2efa530 → 0x2eb4cf0; no local literal arguments recovered; partial | unknown | 500 unsupported; normal request/access gates apply |
| 17 | extraAgents | 0x2976263 / 0x297ea50 | 18 / 0x2efb080 → 0x2eb9ac0; no local literal arguments recovered; partial | 0x2b7c650 | 200 local-state branch; not synchronized-state equivalence; normal request/access gates apply |
| 18 | subAccounts | 0x2976446 / 0x29800f0 | 19 / 0x2ef6040 → 0x2eb4bb0; no local literal arguments recovered; partial | 0x297acc0 | 500 unsupported; normal request/access gates apply |
| 19 | subAccounts2 | 0x2976739 / 0x297d860 | 20 / 0x2efac90 → 0x2eb17e0; no local literal arguments recovered; partial | 0x4716880 | 500 unsupported; normal request/access gates apply |
| 20 | userFees | 0x29762dd / 0x2980e20 | 21? / 0x2ef9110 → 0x2ed6f70; dailyUserVlm, feeSchedule, userCrossRate, userAddRate, userSpotCrossRate, userSpotAddRate, activeReferralDiscount, feeTrialEscrow, nextTrialAvailableTimestamp; partial | 0x297b000 | 500 unsupported; normal request/access gates apply |
| 21 | userRateLimit | 0x2976385 / 0x297d690 | 22 / 0x2efe1a0 → 0x2ed62e0; cumVlm, nRequestsUsed, nRequestsCap, nRequestsSurplus; partial | 0x2b91990 | 500 unsupported; normal request/access gates apply |
| 22 | spotDeployState | 0x29766a5 / 0x297fed0 | 23 / 0x2ef89b0 → 0x2f05e40; states, gasAuction; partial | unknown | 500 unsupported; normal request/access gates apply |
| 23 | spotPairDeployAuctionStatus | 0x29767cd / 0x29691a0 | 24 / 0x2effc50 → 0x2f05cc0; startTimeSeconds, durationSeconds, startGas, currentGas, endGas; partial | unknown | 500 unsupported; normal request/access gates apply |
| 24 | perpDeployAuctionStatus | 0x2976004 / 0x29691a0 | 25 / 0x2effc50 → 0x2f05cc0; startTimeSeconds, durationSeconds, startGas, currentGas, endGas; partial | unknown | 500 unsupported; normal request/access gates apply |
| 25 | votes | 0x2975fba / 0x29824f0 | 26 / 0x2efcaa0 → 0x2eafb90; no local literal arguments recovered; partial | unknown | 500 unsupported; normal request/access gates apply |
| 26 | delegations | 0x297695f / 0x2981650 | 27 / 0x2efbf90 → 0x2eb7600; no local literal arguments recovered; partial | 0x2b7c2b0 | 500 unsupported; normal request/access gates apply |
| 27 | delegatorSummary | 0x2975a29 / 0x2981820 | 28 / 0x2ef4290 → 0x2ed8270; delegated, undelegated, totalPendingWithdrawal, nPendingWithdrawals; partial | unknown | 200 local-state branch; not synchronized-state equivalence; normal request/access gates apply |
| 28 | maxBuilderFee | 0x2976863 / 0x2982b10 | 29 / 0x2f00030 → 0x2ee1ee0; no local literal arguments recovered; partial | 0x2b6e2b0 | 200 local-state branch; not synchronized-state equivalence; normal request/access gates apply |
| 29 | userToMultiSigSigners | 0x29768c3 / 0x297d240 | 30 / 0x2ef76e0 → 0x2f19210; authorizedUsers, threshold; partial | unknown | 500 unsupported; normal request/access gates apply |
| 30 | userRole | 0x297652a / 0x2969e50 | 31 / 0x2efddf0 → 0x2ee27b0; role, data; partial | unknown | 500 unsupported; normal request/access gates apply |
| 31 | perpsAtOpenInterestCap | 0x2976211 / 0x2968e70 | 32 / 0x2ef4640 → 0x2eb07a0; no local literal arguments recovered; partial | unknown | 500 unsupported; normal request/access gates apply |
| 32 | perpDexLimits | 0x2976623 / 0x2968810 | 36 / 0x2ef6430 → 0x2f15410; totalOiCap, oiSzCapPerPerp, maxTransferNtl, coinToOiCap; partial | unknown | 500 unsupported; normal request/access gates apply |
| 33 | validatorL1Votes | 0x2975c73 / 0x2980530 | 33 / 0x2ef9dd0 → 0x2eb6900; no local literal arguments recovered; partial | 0x2666fe0 | 500 unsupported; normal request/access gates apply |
| 34 | marginTable | 0x2975a73 / 0x2968470 | 34 / 0x2efb720 → 0x2f13b90; description, marginTiers; partial | unknown | 500 unsupported; normal request/access gates apply |
| 35 | perpDexs | 0x29759c9 / 0x297f3b0 | 35 / 0x2ef5530 → 0x2eb4e10; no local literal arguments recovered; partial | unknown | 500 unsupported; normal request/access gates apply |
| 36 | allPerpMetas | 0x29759f9 / 0x2982340 | 4 / 0x2efa8e0 → 0x2eb99a0; no local literal arguments recovered; partial | unknown | 500 unsupported; normal request/access gates apply |
| 37 | userDexAbstraction | 0x297591b / 0x2983120 | 37 / 0x2ef7ac0 → no non-common direct callee; no local literal arguments recovered; partial | 0x2a8a600 | 500 unsupported; normal request/access gates apply |
| 38 | perpDexStatus | 0x297690d / 0x2968b40 | 38 / 0x2efc6f0 → 0x2f15560; totalNetDeposit; partial | unknown | 500 unsupported; normal request/access gates apply |
| 39 | borrowLendUserState | 0x29766ef / 0x2980a60 | 39 / 0x2ef5180 → 0x2f0fd90; tokenToState, health, healthFactor; partial | unknown | 500 unsupported; normal request/access gates apply |
| 40 | borrowLendReserveState | 0x2975e9b / 0x297cc60 | 40 / 0x2ef85d0 → 0x2f0fa60; borrowYearlyRate, supplyYearlyRate, balance, utilization, oraclePx, ltv, totalSupplied, totalBorrowed; partial | unknown | 500 unsupported; normal request/access gates apply |
| 41 | allBorrowLendReserveStates | 0x29762ad / 0x297fb50 | 41 / 0x2ef94c0 → 0x2eb1f00; no local literal arguments recovered; partial | unknown | 500 unsupported; normal request/access gates apply |
| 42 | userAbstraction | 0x2976783 / 0x2981c80 | 42 / 0x2ef6bd0 → 0x2ede720; disabled; partial | 0x2a8a600 | 500 unsupported; normal request/access gates apply |
| 43 | perpAnnotation | 0x29758cf / 0x297d420 | 43 / 0x2ef81e0 → 0x2f052a0; category, description, displayName, keywords; partial | 0x297bfa0 | 500 unsupported; normal request/access gates apply |
| 44 | perpCategories | 0x2975b16 / 0x2980380 | 44 / 0x2ef9940 → 0x2eb5140; no local literal arguments recovered; partial | 0x2cf9fd0 | 500 unsupported; normal request/access gates apply |
| 45 | perpConciseAnnotations | 0x2976675 / 0x29806e0 | 45 / 0x2efd200 → 0x2eb9be0; no local literal arguments recovered; partial | 0x2cfa1e0 | 500 unsupported; normal request/access gates apply |
| 46 | tokenAnnotation | 0x2976a23 / 0x2981000 | 46 / 0x2ef81e0 → 0x2f052a0; category, description, displayName, keywords; partial | unknown | 500 unsupported; normal request/access gates apply |
| 47 | tokenConciseAnnotations | 0x2975999 / 0x297dc60 | 47 / 0x2eff060 → 0x2eb8340; no local literal arguments recovered; partial | 0x2cfa3f0 | 500 unsupported; normal request/access gates apply |
| 48 | settledOutcome | 0x2975ca3 / 0x29698d0 | 48 / 0x2ef4da0 → 0x2f16720; spec, settleFraction, details, question; partial | unknown | 500 unsupported; normal request/access gates apply |
| 49 | settledQuestion | 0x2975e2f / 0x2983570 | 49 / 0x2ef7df0 → 0x2f16880; question, name, description, fallbackOutcome, namedOutcomes; partial | unknown | 500 unsupported; normal request/access gates apply |
| 50 | approvedBuilders | 0x2975885 / 0x297fd00 | 50 / 0x2ef6f80 → 0x2eb1d90; no local literal arguments recovered; partial | unknown | 200 local-state branch; not synchronized-state equivalence; normal request/access gates apply |
| 51 | gossipPriorityAuctionStatus | 0x2976a57 / 0x2980c60 | 51 / 0x2f003b0 → 0x2eac810, 0x2eba7a0; no local literal arguments recovered; partial | unknown | 500 unsupported; normal request/access gates apply |
| 52 | outcomeTemplates | 0x29769f3 / 0x297f710 | 52 / 0x2ef49f0 → 0x2eb5000; no local literal arguments recovered; partial | unknown | 500 unsupported; normal request/access gates apply |
| 53 | aqav2InterestHistory | 0x2975965 / 0x2981490 | 53 / 0x2efbad0 → 0x2eb7720; no local literal arguments recovered; partial | unknown | 500 unsupported; normal request/access gates apply |
| 54 | userStarState | 0x29769a9 / 0x2980890 | 54 / 0x2f00880 → 0x2f180e0; dexToState; partial | unknown | 500 unsupported; normal request/access gates apply |
