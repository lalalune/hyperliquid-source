H=research/work-items/RE-002-i3929-p01-lock-site-name
S=research/work-items/ZZ-p01-survey
rm -rf $S; mkdir -p $S; cp $H/match.py $H/census.py $S/
python3 -c "import json;d=json.load(open('$H/packet.json'));d['owners']=[dict(crate='survey',license='MIT',dependency=None,symbol='.')];d['only']=['0x1507f10','0x1508f20','0x15095d0'];d['notes']=dict();d['window_prefix']='node115-survey-';json.dump(d,open('$S/packet.json','w'))"
for cfg in "ref 16" "val 16" "ref 4" "val 4"; do set -- $cfg; v=$1; cgu=$2
 W=$TMPDIR/ign; rm -rf $W $TMPDIR/ign-t; cp -r $H/harness $W
 sed -i 's|\.\./\.\./\.\./\.\./src/|'$PWD'/src/|' $W/Cargo.toml
 sed -i "s/^codegen-units = .*/codegen-units = $cgu/" $W/Cargo.toml
 cat $TMPDIR/ign_$v.rs >> $W/src/lib.rs
 python3 -c "import sys;p=sys.argv[1];s=open(p).read();a=open(sys.argv[2]).read();k='let a = CritMsgIgnores(Vec::new());';s=s.replace(k,k+chr(10)+a,1);open(p,'w').write(s)" $W/src/main.rs $TMPDIR/ign_${v}_main.txt
 CARGO_TARGET_DIR=$TMPDIR/ign-t RUSTFLAGS='-C save-temps' CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked --manifest-path $W/Cargo.toml 2>&1 | grep -E "^error|Finished" -A5 | head -8
 echo "$v cgu $cgu: $(cd $S && python3 match.py --generate $TMPDIR/ign-t/release/deps --packet . 2>&1 | tail -1)"
 python3 $H/near.py $TMPDIR/ign-t/release/deps 0x1507f10:3047 | grep ^0x | cut -c1-200
done
