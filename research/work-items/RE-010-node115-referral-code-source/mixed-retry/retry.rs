        let collision = char::from((rank % 64 * 2 + 1) as u8).to_string();
        let taken = Ok(Outcome::Reply(RegistrationReply { tag: 15, error: Some(0xa7) }));
        assert_eq!(register_with_trees(&mut state,user,&collision,Some(&reward),&mut m,plan),taken);
        assert!(!m.contains_key(&16) && m.contains_key(&24));
        let mixed = (state,m.clone());
        assert_eq!(register_with_trees(&mut state,user,&collision,Some(&reward),&mut m,plan),taken);
        assert_eq!((state,m.clone()),mixed);
        let mut plan = plan;
        plan.address = [0;7]; // no replacement root or leaves
        let mut broken = m.clone();
        broken.get_mut(&36).unwrap()[0x454] ^= 1;
        let saved = broken.clone();
        assert_eq!(register_with_trees(&mut state,user,&key,Some(&reward),&mut broken,plan),Err(SnapshotError::InvalidLayout));
        assert_eq!((state,broken),(mixed.0,saved));
