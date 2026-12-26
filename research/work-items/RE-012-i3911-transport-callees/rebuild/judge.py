"""The class of a compiled callee whose code differs from that of the function #115 has at the destination.

judge(destination, compiled name) -> (class, kind, reason). The first rule that fits wins. The rules were written by reading, for each pair,
the compiled name with the registered label, the texts and the callees of the function of #115. They are decisions, not measurements.
"""
import re

SAME, STAND, CONTRA, UNKNOWN = 'same function', 'stand-in', 'contradiction', 'unknown'
LIB = 'library'  # the same library function, other instance or other units
OWN = 'first-party'  # a reconstruction of that very function; its code differs in this program
ROLE = 'short body'  # the program has a placeholder body under the name of that function
TYPE = 'type'  # generic source, but another type argument than #115 has there
DECL = 'declared'  # the program only names the function; the body is elsewhere or empty
OTHER = 'other name'  # the compiled name does not name the function of #115
TEXT = {
    LIB: 'the same library function: the name agrees with the registered label; other instance, units or inlining in this program',
    OWN: 'the reconstruction of this very function (name and registered label agree); other units or inlining in this program',
    ROLE: 'the program has a short placeholder body under the name of this function',
    OTHER: '', TYPE: ''}


def h(*addresses):
    return set(addresses)


R = [
    # generic debug shells and encoders: the type argument
    (r'^<&T as core::fmt::Debug>::fmt', h(0x5a2ead0), STAND, TYPE, 'LimitedDisplay<T> is generic; the program has T = str. #115 formats Result<SocketAddr, anyhow::Error> here (harness result-debug has that type)'),
    (r'^<&T as core::fmt::Debug>::fmt', h(0x4e392f0), CONTRA, TYPE, 'the program formats a made-up MediumErr; #115 goes to anyhow::ErrorImpl::debug'),
    (r'^<&T as core::fmt::Debug>::fmt', h(0x50d8c60), CONTRA, TYPE, 'the program formats a made-up OkNiche; #115 goes to the Display of SocketAddrV4 or SocketAddrV6'),
    (r'^<&T as core::fmt::Debug>::fmt', h(0x5a2e730), STAND, TYPE, 'LimitedDisplay<T> is generic; the program has T = str, #115 GossipRpcResponse (its variant names are in the callee)'),
    (r'^<&T as core::fmt::Debug>::fmt', h(0x57d12a0), STAND, TYPE, 'LimitedDisplay<T> is generic; the program has T = str, #115 TcpGreeting (its field names are in the callee)'),
    (r'^<&T as core::fmt::Debug>::fmt', h(0x57d1030), STAND, TYPE, 'LimitedDisplay<T> is generic; the program has T = str, #115 L1Hash (its name is in the callee)'),
    (r'^<&T as core::fmt::Debug>::fmt', h(0x5a2d200), STAND, TYPE, 'LimitedDisplay<T> is generic; the program has T = str, #115 NodeIp'),
    (r'^<&T as core::fmt::Debug>::fmt', h(0x5b08d00), STAND, TYPE, 'LimitedDisplay<T> is generic; the program has T = str, #115 a list (the callee writes [ and entries)'),
    (r'^<&T as core::fmt::Debug>::fmt', h(0x53d56f0), STAND, TYPE, 'LimitedDisplay<T> is generic; the program has T = str, #115 a set of Ipv4Addr (the callee writes { and entries)'),
    (r'^<&T as core::fmt::Debug>::fmt', h(0x5615db0, 0x24a6610), STAND, TYPE, 'LimitedDisplay<T> is generic; the program has T = str, #115 an unsigned integer'),
    (r'^<&T as core::fmt::Debug>::fmt', h(0x4f0da20), SAME, LIB, 'Debug of a reference to str in both: both go to <str as Debug>::fmt'),
    # the minute counter
    (r'minute::reset::Reset::apply', h(0x4780430), CONTRA, OTHER, 'net_utils adds the time to a map of its own; #115 calls the timed run of base/src/bucket_guard.rs, which records into the shared observer'),
    (r'Serializer::collect_map', h(0x4776230), CONTRA, OTHER, 'the program writes the table of delays as a JSON object; #115 calls collect_seq, which writes an array of pairs'),
    # the report writers
    (r'write_text_line::write_frame', h(0x25ec850), CONTRA, TYPE, 'the source writes the LZ4 total (two u64 and one f64); #115 writes the JSON line for registering a request, which holds a ReplayRange'),
    (r'^(stream|line)::|drop_in_place<stream::', None, SAME, OWN, ''),
    # typed reads and writes with placeholder types
    (r'encode_in_place', h(0x4e49fc0), SAME, OWN, 'the out-of-line blocking dispatch of the rejection greeting; 568 instead of 534 bytes in this program'),
    (r'encode_in_place', None, STAND, TYPE, 'write_bincode is generic; the program encodes AbciStreamGreeting, #115 another message (packet data-wave3: message type unknown)'),
    (r'bincode_fork::enc::encode_sized', None, SAME, OWN, 'the two-pass encoder for the message of this wrapper, which packet message-encode names; other size in this program'),
    (r'blocking::(T\d+\w*|Enum5Drop) as blocking::Decode|blocking::(T\d+\w*|Enum5Drop) as core::ops::drop::Drop|drop_in_place<blocking::T\d+Drop>|blocking::decode_\d+', None, STAND, TYPE, 'typed read is generic; the program decodes a placeholder with the size and drop shape of the message'),
    (r'timed_decode::typed::maybe_block_in_place', None, SAME, OWN, 'the same net_utils function for a payload of the same size; the blocking part is short in this program'),
    (r'Result<timed_decode::(typed|w2)::\w+,', None, STAND, TYPE, 'typed read is generic; the program has a placeholder payload with the size of the message'),
    (r'worker_scope_(sret|u32)', None, STAND, OTHER, 'the program has a short body in place of the lock scope that #115 runs on the worker'),
    (r'maybe_block_in_place<\[u64; 7\],blocking::owned', None, STAND, TYPE, 'drop of the captured environment: the closure is a placeholder that owns one vector'),
    (r'limited_decode::decode_value', None, SAME, OWN, 'a 5-byte jump to the decoder of TcpGreeting, which #115 has here itself'),
    (r'^<consensus_decode::consensus::Signed as', None, STAND, ROLE, 'the program reads sender and tag only and returns an error for every payload'),
    (r'drop_in_place<consensus_decode::consensus::Signed>', None, STAND, TYPE, 'the message of the program has placeholder key and value types in its trees'),
    # layout models
    (r'ip_semaphore_constructor::Value50b?\b', None, STAND, OTHER, 'a value of the same size with an opaque drop in place of the registry map'),
    (r'rw_tracking::State as core::ops::drop::Drop', None, STAND, OTHER, 'an opaque drop in place of the drop of the guarded state (a box of 0x4e38 bytes, an Arc and one more value)'),
    (r'rw_tracking::Observer as|drop_in_place<boundary::Profile>', h(0x5620af0), STAND, ROLE, 'drop of the lock observer'),
    (r'observer_layout::Observer', None, STAND, ROLE, 'drop of the latency observer, a layout model in the program'),
    (r'boundary::Liner', None, STAND, ROLE, 'drop of the line writer: string, registration and optional record writer'),
    (r'location::Writer|record_writer::RecordWriter', None, SAME, OWN, 'flushing drop of the record writer'),
    (r'model::close_writer', None, STAND, ROLE, 'drop of the rolling line writer'),
    (r'boundary::Guard as', h(0x15516f0), STAND, ROLE, 'drop of the lock id: its name leaves the shared table'),
    (r'registration::Registration as', None, SAME, OWN, 'drop of the registration'),
    (r'boundary::Profile::without_sampling', None, STAND, ROLE, ''),
    # the readers of a gossip greeting and of a gossip response
    (r'^up::codec::decode', h(0x2700010), STAND, ROLE, 'the program has a short model of the greeting decoder and its timer'),
    (r'FrameRead::read_bytes', h(0x2b788e0), SAME, OWN, ''),
    (r'TcpRead::read_bincode', h(0x2b7a0b0), SAME, OWN, 'the conversion of the decode error into an anyhow error with the text of #115; 141 instead of 144 bytes in this program'),
    (r'semaphore_slot', h(0x476fb90), SAME, OWN, ''),
    (r'message_decode::response::GossipResponse', h(0x26b1000, 0x2e466b0), SAME, OWN, ''),
    (r'rw_lock::profiles::factory::', h(0x4772530), SAME, OWN, ''),
    # channels
    (r'messages::(Task|PeerView|Message|Words)|channels::Timed|mpsc::unbounded::Unbounded(Sender|Receiver)<|chan::Chan<', None, SAME, LIB, 'the same drop of tokio 1.53.1 for the queue of this constructor; the payload in the program is a placeholder of the same size'),
    (r'alloc::sync::Arc<T,C,A>::drop_slow|alloc::sync::Arc<T,A>::drop_slow', h(0x5a8c3e0), STAND, TYPE, 'net_utils::channel::Sender<T> is generic; the program has the placeholder payload Arc<users::X>'),
    (r'alloc::sync::Arc<T,C,A>::drop_slow|alloc::sync::Arc<T,A>::drop_slow', None, SAME, LIB, 'Arc::drop_slow of the same pointee'),
    # short bodies under the role's name
    (r'^(update|create|draw|start|drive|node115_observer_create|node115_site_name)$', None, STAND, DECL, 'the program only declares this external function; it has no body of it, or a short one'),
    (r'boundary::(expand|is_file|report|start|utc_now)$|critical::report|rate_reload::report|report::(log|into_hourly|open_liner|load)$|location::(open|rotate|now|tick)$|open_tracker|transport_savep::(prepare|stage)|write_to_file|store::load|report_rows::write|rate_charge::Output::write|model::(write_rows|write_total|consume|release_timer)|two_pass::(size|write)_greeting|wire::Compression::record|wire::decode_block|savep::\{\{closure', None, STAND, ROLE, ''),
    (r'core::ops::function::FnOnce::call_once', h(0x5cfc6f0), SAME, LIB, 'the destructor closure of the tokio context cell'),
    (r'core::ops::function::FnOnce::call_once', h(0x1568de0, 0x15689d0), SAME, OWN, 'the initializer of the same lazy cell, in another version or size'),
    (r'core::ops::function::FnOnce::call_once', None, STAND, OTHER, 'the initializer of a lazy cell: the program has an empty one'),
]
LIBS = r'_RNvXsq_NtCslNYArtu3iFV_5alloc|tokio|parking_lot|serde_core|serde_json|rmp_serde|rmp::encode|chrono|hashbrown|alloc::|core::slice|std::|std\d|anyhow|serde::|btree|RawVec'
FIRST = r'net_utils|node115_base|ip_admission|evm_decode|abci_decode|consensus_decode|greetings::|codec::Decode|bincode_fork|getters::|observer::Observer|LimitSource|locks::Access|wire::Stream|caller::start|AlertConfig|LimitedDisplay<T> as core::fmt::Display|capture::Pair'


def judge(dest, n):
    for pattern, places, c, kind, why in R:
        if (places is None or dest in places) and re.search(pattern, n):
            return c, kind, why or TEXT[kind]
    if re.search(FIRST, n):
        return SAME, OWN, TEXT[OWN]
    if re.search(LIBS, n):
        return SAME, LIB, TEXT[LIB]
    return UNKNOWN, '', ''
