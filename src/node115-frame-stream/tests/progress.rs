use node115_frame_stream::{FrameError, FrameReader, Status};

#[test]
fn both_native_readers_report_after_completed_body_reads() {
    let mut reader = FrameReader::new(0);
    let rows = include_str!(
        "../../../research/work-items/RE-012-i3911-frame-reader-replay/large-progress/polls.tsv"
    );
    for line in rows.lines() {
        let fields: Vec<_> = line.split('\t').collect();
        let size: u32 = fields[1].parse().unwrap();
        let count: usize = fields[3].parse().unwrap();
        let mut input = Vec::new();
        if fields[2] == "0" {
            reader = FrameReader::new(size.into());
            input.extend_from_slice(&size.to_be_bytes());
            input.push(0);
        }
        input.resize(input.len() + count, 0);
        let before = reader.requested_bytes();
        let mut reports = Vec::new();
        let result = reader.feed_with_progress(&input, |done, total| {
            reports.push(format!("{done}/{total}"));
        });
        assert_eq!(result.consumed, input.len(), "{line}");
        assert_eq!(
            reader.requested_bytes() - before,
            fields[5].parse::<u64>().unwrap(),
            "{line}"
        );
        if reports.is_empty() {
            reports.push("-".into());
        }
        assert_eq!(reports.join(","), fields[6], "{line}");
        match fields[4] {
            "pending" => assert_eq!(result.status, Status::Pending),
            "ok" => assert!(
                matches!(result.status, Status::Complete(data) if data.len() == size as usize)
            ),
            "err" => {
                assert_eq!(result.status, Status::Pending);
                assert_eq!(reader.eof().status, Status::Failed(FrameError::EarlyEof));
            }
            _ => panic!("{line}"),
        }
    }
}
