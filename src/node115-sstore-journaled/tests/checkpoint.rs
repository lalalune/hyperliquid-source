use node115_sstore_journaled::*;

#[test]
fn retained_revert_traces() {
    // Non-marker payloads are projected to nonce bumps to count dispatches.
    let address = [7; 20];
    let mut count = 0;
    for row in include_str!("checkpoint.txt").lines() {
        let fields: Vec<u64> = row.split_whitespace().map(|v| v.parse().unwrap()).collect();
        let [
            logs,
            len,
            depth,
            watermark,
            spec,
            stop,
            cut_logs,
            cut_journal,
            cut_water,
            final_logs,
            final_len,
            final_depth,
            final_water,
            calls,
        ] = fields[..]
        else {
            panic!("{row}")
        };
        let mut host = Host::default();
        host.accounts.insert(
            address,
            Account {
                nonce: 100,
                ..Default::default()
            },
        );
        for i in 0..len {
            host.journal.push(if i == stop {
                Entry::ReplayStop
            } else {
                Entry::NonceBump { address }
            });
        }
        let mut frame = FrameState {
            logs: (0..logs).collect(),
            depth,
            watermark,
        };
        let checkpoint = Checkpoint {
            logs: cut_logs as usize,
            journal: cut_journal as usize,
            watermark: cut_water,
        };
        revert_checkpoint(&mut host, &mut frame, checkpoint, spec as u8).unwrap();
        assert_eq!(frame.logs, (0..final_logs).collect::<Vec<_>>(), "{row}");
        assert_eq!(
            (frame.depth, frame.watermark),
            (final_depth, final_water),
            "{row}"
        );
        assert_eq!(host.journal.len() as u64, final_len, "{row}");
        assert_eq!(100 - host.accounts[&address].nonce, calls, "{row}");
        count += 1;
    }
    assert_eq!(count, 1800);
}

#[test]
fn stop_or_fault_after_storage_undo() {
    let address = [8; 20];
    let key = [42; 4];
    for stop in [true, false] {
        let mut host = Host::default();
        host.accounts.entry(address).or_default().storage.insert(
            key,
            Slot {
                original: [0; 4],
                present: [3; 4],
                transaction_id: 1,
                cold: 0,
            },
        );
        let change = |v| Entry::StorageChanged {
            address,
            key,
            had_value: [v; 4],
        };
        let barrier = if stop {
            Entry::ReplayStop
        } else {
            Entry::StorageWarmed {
                address,
                key: [99; 4],
            }
        };
        host.journal = vec![change(0), barrier, change(1), change(2)];
        let mut frame = FrameState {
            logs: vec![1, 2, 3],
            depth: 1,
            watermark: 7,
        };
        let result = revert_checkpoint(
            &mut host,
            &mut frame,
            Checkpoint {
                logs: 1,
                journal: 0,
                watermark: 5,
            },
            3,
        );
        assert_eq!(
            result,
            if stop {
                Ok(())
            } else {
                Err(RevertFault::MissingSlot)
            }
        );
        assert_eq!(
            frame,
            FrameState {
                logs: vec![1],
                depth: 0,
                watermark: 5
            }
        );
        assert!(host.journal.is_empty());
        assert_eq!(host.accounts[&address].storage[&key].present, [1; 4]);
    }
}
