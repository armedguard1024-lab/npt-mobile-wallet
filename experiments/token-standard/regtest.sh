#!/usr/bin/env bash
# Runs examples/regtest.rs against a throwaway regtest node on this machine.
# Usage: ./regtest.sh <directory with neptune-core and neptune-cli 0.21.0>
set -euo pipefail

bin="$(cd "${1:?usage: ./regtest.sh <directory with neptune-core and neptune-cli>}" && pwd)"
cd "$(dirname "$0")"
# Unoptimized builds of the node and its CLI need a lot of stack.
ulimit -s 65536 2>/dev/null || true
export RUST_MIN_STACK=67108864
cargo build --example regtest
example="$(cargo metadata --format-version 1 --no-deps |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug/examples/regtest"

data="$(mktemp -d)"
node=""
cleanup() {
    [ -z "$node" ] || { kill "$node" 2>/dev/null || true; wait "$node" 2>/dev/null || true; }
    cp "$data/node.log" "${NODE_LOG:-/dev/null}" 2>/dev/null || true
    rm -rf "$data"
}
trap cleanup EXIT

# Its own wallet and data; it listens on this machine only and has no peers.
export HOME="$data" XDG_DATA_HOME="$data"
"$bin/neptune-core" --network regtest --data-dir "$data/node" \
    --peer-listen-addr 127.0.0.1 --peer-port 29798 --quic-port 29800 --tcp-port 29801 --rpc-port 29799 --max-num-peers 0 \
    --listen-rpc 127.0.0.1:29797 --rpc-modules Node,Chain,Archival,Wallet,Mempool \
    --unsafe-rpc --tx-proof-upgrading --tx-proving-capability singleproof >"$data/node.log" 2>&1 &
node=$!

for _ in $(seq 60); do
    (exec 3<>/dev/tcp/127.0.0.1/29797) 2>/dev/null && break
    kill -0 "$node" 2>/dev/null || { tail -20 "$data/node.log"; exit 1; }
    sleep 1
done
"$example" http://127.0.0.1:29797 "$bin/neptune-cli" 29799
