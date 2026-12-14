use node_runtime::stream_msg::{AbciLatencyMetric::*, AbciLatencySampler, AbciTimingInput};
use node115_base::{record_writer::RecordWriter, time::NaiveDateTime};

fn time(text: &str) -> NaiveDateTime {
    text.parse().unwrap()
}

fn block(block_time: NaiveDateTime) -> AbciTimingInput {
    AbciTimingInput {
        hardfork_version: 5,
        height: u64::MAX,
        evm_block_num: 17,
        block_time,
    }
}

#[test]
fn missing_start_suppresses_output_and_finish_retains_the_start() {
    let mut sampler = AbciLatencySampler::new(1);
    let t = time("2024-03-01T00:00:00");
    let next = time("2024-03-01T00:00:00.000000001");
    let no_sample = |_, _| panic!("unexpected observer");
    assert!(
        sampler
            .finish_block_at(block(t), t, true, no_sample, None)
            .is_none()
    );
    sampler.begin_block_at(t, no_sample);
    let mut observations = vec![];
    let mut push = |k, s| observations.push((k, s));
    sampler
        .finish_block_at(block(next), next, true, &mut push, None)
        .unwrap();
    sampler
        .finish_block_at(block(t), t, false, &mut push, None)
        .unwrap();
    sampler.begin_block_at(time("2024-02-29T23:59:59.999999999"), &mut push);
    sampler.begin_block_at(t, &mut push);
    assert_eq!(
        observations,
        [
            (BlockDelay, 0.),
            (ApplyDuration, 1e-9),
            (ApplyDuration, 0.),
            (BeginInterval, 0.),
            (BeginInterval, 1e-9)
        ]
    );
}

#[test]
fn capped_observers_do_not_clip_block_delay_or_json_duration() {
    let mut sampler = AbciLatencySampler::new(1);
    let begin = time("2024-02-29T23:59:59.000001");
    let end = time("2024-03-01T00:01:00.250001");
    let input = block(time("2024-02-29T23:57:59.000001"));
    let mut observed = Vec::new();
    let mut push = |k, s| observed.push((k, s));
    sampler.begin_block_at(begin, &mut push);
    let dir = std::env::temp_dir().join(format!("node115-latency-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("samples");
    let mut writer = RecordWriter::open(path.to_str().unwrap().to_owned());
    let record = sampler
        .finish_block_at(input, end, true, &mut push, Some(&mut writer))
        .unwrap();
    sampler.begin_block_at(end, &mut push);
    assert_eq!(
        observed,
        [
            (BlockDelay, 120.),
            (ApplyDuration, 60.),
            (BeginInterval, 60.)
        ]
    );
    assert_eq!(record.apply_duration, 61.25);
    // Check before dropping the writer to distinguish the explicit flush.
    let bytes = std::fs::read_to_string(&path).unwrap();
    drop(writer);
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_dir(&dir).unwrap();
    assert_eq!(
        bytes,
        concat!(
            r#"{"hardfork_version":5,"height":18446744073709551615,"evm_block_num":17,"#,
            r#""block_time":"2024-02-29T23:57:59.000001","begin_block_wall_time":"2024-02-29T23:59:59.000001","apply_duration":61.25}"#,
            "\n"
        )
    );
}

#[test]
fn begin_callback_failure_does_not_publish_the_new_anchor() {
    let mut sampler = AbciLatencySampler::new(0);
    let start = time("2000-02-29T00:00:00");
    let end = time("2000-02-29T00:00:01");
    sampler.begin_block_at(start, |_, _| unreachable!());
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        sampler.begin_block_at(end, |_, _| panic!("observer"));
    }));
    assert!(result.is_err());
    let sample = sampler
        .finish_block_at(block(end), end, false, |_, _| {}, None)
        .unwrap();
    assert_eq!(sample.begin_block_wall_time, start);
    assert_eq!(sample.apply_duration, 1.);
}
