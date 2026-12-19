set -eu
p=research/work-items/RE-002-node115-rpc-build-partials
out=${1:?output dir}
echo "$ sh research/work-items/RE-011-i3922-evm-rpc-server-macro/build.sh $out/build (that packet's pinned build, unchanged)"
sh research/work-items/RE-011-i3922-evm-rpc-server-macro/build.sh $out/build
echo "$ python3 $p/census.py --generate $out/build"
python3 $p/census.py --generate $out/build
