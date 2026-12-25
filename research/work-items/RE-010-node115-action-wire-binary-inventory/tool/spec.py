"""What belongs to each component, stated by scope (docs/COMPONENTS.md, issues #3911 #3912 #3913 #3917, the mapped inventories).

files    source files of the component, as they occur in panic Locations
roots    types whose module or name puts them in the component. Types that the binary shows only inside roots are added by `closure_of_types`
names    literal names or messages that only this component has (a name also found in a function with evidence for something else is dropped)
shared   types that sit in the component and also in another container: leads
The five functions the fees review found missing are deliberately in no list here; `inventory.py --check` proves that the rules find them.
"""
SPEC = {
    'transport': {
        'issue': 3911,
        'files': ['net_utils/src/'],
        'roots': {'AlertConfig': 'limits of net_utils/src/rate_limiter.rs and rw_lock.rs reports', 'NodeIp': 'address newtype of IP admission'},
        'shared': {'FirewallEntry': 'node/src/firewall_ips.rs; the issue lists IP admission under transport'},
        'names': [r'tcp_lz4\w*', r'tcp_traffic\w*', r'lz4_stats\w*', r'ip_semaphore\w*', r'rate_limiter\w*', r'TcpStream\w*', r'TcpListener\w*',
                  r'bucket_limit_mult_threshold', r'ip_rate_limiter\w*'],
    },
    'bridge': {
        'issue': 3917,
        'files': ['l1/src/bridge2.rs', 'l1/src/bridge_request.rs'],
        'roots': {'Bridge2': 'l1/src/bridge2.rs', 'BridgeEpoch': 'name', 'BridgeValidator': 'name', 'BridgeValidatorSet': 'name; its fields are signed by the '
                  'validator-set request', 'DepositVoteStats': 'name; votes on deposits', 'DestinationChainId': 'chain of a bridge request', 'EventType':
                  'kind of Ethereum event', 'EthEventId': 'held by Bridge2', 'UserAndUsd': 'deposit vote key', 'DestinationAndUsd': 'withdrawal vote key'},
        'shared': {'RawSignatureTracker': 'l1/src/raw_signature_tracker.rs, generic; Bridge2 holds five of the instances',
                   'PendingWithdrawals': 'held by CStaking, so staking and not the bridge by containment', 'TotalWithdrawal': 'held by PendingWithdrawals'},
        'names': [r'Bridge2(Mainnet|Testnet)', r'Usdc2(Mainnet|Testnet)', r'modify(Locker|Finalizer)', r'requestWithdrawal', r'updateValidatorSet',
                  r'invalidateWithdrawals', r'eth_id_to_\w+', r'withdrawal_\w+', r'finished_withdrawal\w*', r'validator_set_signatures\w*',
                  r'(Requested|Finalized|Invalidated)(Withdrawal|ValidatorSetUpdate)'],
    },
    'fees': {
        'issue': 3913,
        'files': ['l1/src/fees/', 'l1/src/raw_vlm.rs', 'l1/src/scaled_vlm.rs'],
        'roots': {'FeeTracker': 'l1/src/fees/', 'FeeSchedule': 'held by FeeTracker', 'NewFeeSchedule': 'name; the vote that replaces the FeeSchedule',
                  'RawVlm': 'l1/src/raw_vlm.rs', 'ScaledVlm': 'l1/src/scaled_vlm.rs', 'DailyScaledVlms': 'name', 'AddCrossScaledVlm': 'name',
                  'ScaledAndRawVlm': 'name', 'UserFeeState': 'name', 'ReferralState': 'name', 'ReferrerState': 'name', 'FeeRateMapSerde': 'name',
                  'CollectedBuilderFees': 'name', 'Discount': 'newtype in the referral and stake discount fields'},
        'shared': {'SubBuilder': 'held by OrderBuilderInfo (orders and order actions), not by FeeTracker', 'OrderBuilderInfo': 'builder fee of an order',
                   'Hip3DeployerFee': 'held by MainOrHip3 (perp dex state)', 'Hip3DeployerFeeState': 'held by MainOrHip3', 'UnvalidatedHip3DeployerFee':
                   'payload of a deploy action', 'StartFeeTrialAction': 'action payload that starts a FeeTrial', 'RegisterReferrerAction': 'action payload',
                   'SetReferrerAction': 'action payload', 'ApproveBuilderFeeAction': 'action payload', 'TestnetReassessFeesAction': 'action payload'},
        'names': [r'fee_schedule', r'referr(er|al)\w*', r'unrewarded_users', r'total_(spot_)?fees_collected', r'collected_builder\w*', r'trials_disabled',
                  r'FeeRateMapSerde', r'(perp|spot)(Add|Cross)\w*', r'\w*[sS]take_?[dD]iscount\w*', r'\w*_vlms?', r'n_per_bucket',
                  r'cum\w*Referr\w*', r'needToCreateCode', r'activeReferralDiscount', r'dailyUserVlm'],
    },
    'action-wire': {
        'issue': 3912,
        'files': ['l1/src/action/', 'l1/src/action_delayer.rs'],
        'roots': {'DelayedAction': 'l1/src/action_delayer.rs; holds an Action', 'ActionDelayer': 'l1/src/action_delayer.rs', 'DelayedActionBroadcaster': 'name',
                  'MultiSigPayload': 'signed payload that holds an Action', 'DelayedActionId': 'held by DelayedAction'},
        # Newtype and enum names have no counted decoder, so containment cannot reach them; the suffix is the evidence.
        'pattern': r'\w*(?:Action[23]?|ActionVariant)$',
        # State that stores votes on actions. It is not an action type, but its presence as a container does not make a payload shared.
        'neutral': ['UniqueKeyState', 'ValidatorL1VoteTracker', 'ActionTracker', 'UnvalidatedCollection'],
        'shared': {},
        'names': [r'HyperliquidSignTransaction', r'signatureChainId', r'hyperliquidChain'],
    },
}
# Files whose small functions are inlined everywhere: a Location in them says nothing about the function that holds it.
UTILITY = r'(?:base/|global_constants/|l1/src/qtys/|l1/src/asset/|l1/src/wire_qty|l1/src/utils)'
MISSED_BY_REGISTRY = [0x3c1ba40, 0x44896f0, 0x3c10000, 0x44859a0, 0x3c0e500]
