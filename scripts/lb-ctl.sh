#!/usr/bin/env bash
set -euo pipefail
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$REPO_DIR/lb-ctl/target/release/lb-ctl"
if [[ ! -x "$BIN" ]]; then
  cargo build --release --manifest-path "$REPO_DIR/lb-ctl/Cargo.toml"
fi
exec sudo env \
  "PATH=$PATH:$HOME/.cargo/bin" \
  "RUSTUP_HOME=$HOME/.rustup" \
  "CARGO_HOME=$HOME/.cargo" \
  "$BIN" "$@"
