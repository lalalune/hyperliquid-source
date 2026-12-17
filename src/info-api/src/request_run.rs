//! Step order and bookkeeping of one `/info` request, from the matched handler body
//! `0x2e3ed10..0x2e414d3` (node #115, RE-015-node115-info-api-identity-batch-10).
//!
//! The request is encoded to JSON before the service runs. An encoding failure ends the request
//! with status 500: the service is not called and nothing is recorded. Two clocks are read. The
//! first covers encoding and goes to the rate-limiter metric. The second covers the service only.

use crate::request::InfoRequestKind;
use crate::router::{sanitize_elapsed_secs, HTTP_STATUS_INTERNAL_ERROR, HTTP_STATUS_OK};

/// What the handler keeps about a request that reached the service.
#[derive(Clone, Debug, PartialEq)]
pub struct RequestRecord<V> {
    /// The encoded request.
    pub value: V,
    /// Service time in seconds; encoding time is not part of it.
    pub elapsed_secs: f64,
    /// Entry of the weight table at `0x618238`.
    pub weight: u64,
    /// Always false in this body (`0x2e3fc57`).
    pub cached: bool,
}

/// Reply, status and record of one request. `reply` is `None` for the error reply.
#[derive(Clone, Debug, PartialEq)]
pub struct RequestRun<R, V> {
    pub reply: Option<R>,
    pub status: u16,
    pub record: Option<RequestRecord<V>>,
}

/// Runs one request. `clock` returns seconds, `metric` receives the encoding time.
pub fn run_request<R, V, E, F>(
    kind: InfoRequestKind,
    mut clock: impl FnMut() -> f64,
    encode: impl FnOnce() -> Result<V, E>,
    metric: impl FnOnce(f64),
    service: impl FnOnce() -> Result<R, F>,
) -> RequestRun<R, V> {
    let start = clock();
    let Ok(value) = encode() else {
        return RequestRun {
            reply: None,
            status: HTTP_STATUS_INTERNAL_ERROR,
            record: None,
        };
    };
    metric(sanitize_elapsed_secs(clock() - start));
    let start = clock();
    let reply = service().ok();
    let elapsed_secs = sanitize_elapsed_secs(clock() - start);
    let status = if reply.is_some() {
        HTTP_STATUS_OK
    } else {
        HTTP_STATUS_INTERNAL_ERROR
    };
    RequestRun {
        reply,
        status,
        record: Some(RequestRecord {
            value,
            elapsed_secs,
            weight: kind.base_weight(),
            cached: false,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clock(times: &[f64]) -> impl FnMut() -> f64 + '_ {
        let mut times = times.iter();
        move || {
            *times
                .next()
                .expect("one more clock read than the node makes")
        }
    }

    #[test]
    fn success_records_only_the_service_time() {
        let mut metric = None;
        let run = run_request(
            InfoRequestKind::PerpDexs,
            clock(&[1.0, 1.5, 10.0, 12.0]),
            || Ok::<_, ()>("value"),
            |seconds| metric = Some(seconds),
            || Ok::<_, ()>("reply"),
        );
        assert_eq!(metric, Some(0.5));
        assert_eq!((run.reply, run.status), (Some("reply"), 200));
        let record = run.record.unwrap();
        assert_eq!((record.value, record.elapsed_secs), ("value", 2.0));
        assert_eq!((record.weight, record.cached), (60, false));
    }

    #[test]
    fn service_error_is_recorded_with_status_500() {
        let run = run_request(
            InfoRequestKind::ClearinghouseState,
            clock(&[0.0, 0.0, 5.0, 4.0]),
            || Ok::<_, ()>(()),
            |_| {},
            || Err::<(), _>("failure"),
        );
        assert_eq!((run.reply, run.status), (None, 500));
        let record = run.record.unwrap();
        // A clock that goes backwards counts as zero.
        assert_eq!((record.elapsed_secs, record.weight), (0.0, 2));
    }

    #[test]
    fn encoding_error_skips_metric_service_and_record() {
        let run = run_request(
            InfoRequestKind::PerpDexs,
            clock(&[0.0]),
            || Err::<(), _>("encoding"),
            |_| panic!("metric after an encoding error"),
            || -> Result<(), ()> { panic!("service after an encoding error") },
        );
        assert_eq!((run.reply, run.status, run.record), (None, 500, None));
    }
}
