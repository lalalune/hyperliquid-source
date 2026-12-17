use std::fmt::{Debug, Display, Formatter, Result};

macro_rules! render {
    ($entry:ident, $ty:ty) => {
        #[no_mangle]
        pub fn $entry(value: &&$ty, out: &mut Formatter<'_>) -> Result {
            Debug::fmt(*value, out)
        }
    };
}

#[derive(Debug)]
pub enum Initiator {
    User,
    Library,
    Remote,
}

#[derive(Debug)]
pub enum StreamError {
    InactiveStreamId,
    UnexpectedFrameType,
    PayloadTooBig,
    Rejected,
    ReleaseCapacityTooBig,
    OverflowedStreamId,
    MalformedHeaders,
    MissingUriSchemeAndAuthority,
    PollResetAfterSendResponse,
    SendPingWhilePending,
    SendSettingsWhilePending,
    PeerDisabledServerPush,
}

#[derive(Debug)]
pub enum UserError {
    Body,
    BodyWriteAborted,
    MakeService,
    Service,
    UnexpectedHeader,
    UnsupportedVersion,
    UnsupportedRequestMethod,
    UnsupportedStatusCode,
    AbsoluteUriRequired,
    NoUpgrade,
    ManualUpgrade,
    WithoutShutdownNonHttp1,
    DispatchGone,
}

#[derive(Debug)]
pub enum ShortError {
    Body,
    MakeService,
    Service,
    UnexpectedHeader,
    UnsupportedVersion,
    UnsupportedRequestMethod,
    UnsupportedStatusCode,
    AbsoluteUriRequired,
    NoUpgrade,
    ManualUpgrade,
    WithoutShutdownNonHttp1,
}

impl Display for StreamError {
    fn fmt(&self, out: &mut Formatter<'_>) -> Result {
        use StreamError::*;
        out.write_str(match self {
            InactiveStreamId => "inactive stream",
            UnexpectedFrameType => "unexpected frame type",
            PayloadTooBig => "payload too big",
            Rejected => "rejected",
            ReleaseCapacityTooBig => "release capacity too big",
            OverflowedStreamId => "stream ID overflowed",
            MalformedHeaders => "malformed headers",
            MissingUriSchemeAndAuthority => "request URI missing scheme and authority",
            PollResetAfterSendResponse => "poll_reset after send_response is illegal",
            SendPingWhilePending => "send_ping before received previous pong",
            SendSettingsWhilePending => "sending SETTINGS before received previous ACK",
            PeerDisabledServerPush => "sending PUSH_PROMISE to peer who disabled server push",
        })
    }
}

#[no_mangle]
pub fn explain(value: &&StreamError, out: &mut Formatter<'_>) -> Result {
    Display::fmt(*value, out)
}

render!(initiator, Initiator);
render!(stream, StreamError);
render!(user, UserError);
render!(short, ShortError);
render!(io_kind, std::io::ErrorKind);

fn main() {
    std::hint::black_box([
        initiator as *const (),
        stream as *const (),
        user as *const (),
        short as *const (),
        io_kind as *const (),
        explain as *const (),
    ]);
    #[cfg(paired)]
    std::hint::black_box([
        <Initiator as Debug>::fmt as *const (),
        <StreamError as Debug>::fmt as *const (),
    ]);
}
