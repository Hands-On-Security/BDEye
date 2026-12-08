#!/usr/bin/env bash
# Copyright (C) 2026 Pascal Gujer, Hands-On Security.
# SPDX-License-Identifier: GPL-3.0-only
# Additional author-attribution term: see LICENSE-NOTICE.md.
# Build the four supported BDEye CLI platforms from a macOS host.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

if [[ "$(uname -s)" != Darwin ]]; then
  echo "This script needs macOS and Xcode to link both macOS binaries." >&2
  exit 1
fi

# Prefer rustup over an unrelated system/Homebrew Rust installation.
if [[ -x "$HOME/.cargo/bin/cargo" && -x "$HOME/.cargo/bin/rustup" ]]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi

for tool in cargo rustup xcrun x86_64-w64-mingw32-gcc docker shasum; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "Missing required tool: $tool" >&2
    exit 1
  fi
done
if ! docker info >/dev/null 2>&1; then
  echo "Docker is not running; it is required for the Linux x86-64 build." >&2
  exit 1
fi

echo "Installing Rust targets if needed..."
rustup target add aarch64-apple-darwin x86_64-apple-darwin x86_64-pc-windows-gnu

echo "Building macOS Apple Silicon..."
cargo build --locked --release --bin bdeye --all-features --target aarch64-apple-darwin

echo "Building macOS Intel..."
cargo build --locked --release --bin bdeye --all-features --target x86_64-apple-darwin

echo "Building Windows x86-64 (MinGW)..."
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
  cargo build --locked --release --bin bdeye --all-features --target x86_64-pc-windows-gnu

echo "Building Linux x86-64 in Docker..."
docker run --rm --platform linux/amd64 \
  --user "$(id -u):$(id -g)" \
  --env HOME=/tmp --env CARGO_HOME=/tmp/cargo \
  --volume "$repo_root:/work" --workdir /work \
  rust:1.90.0 \
  cargo build --locked --release --bin bdeye --all-features --target x86_64-unknown-linux-gnu

output_dir="$repo_root/output/binaries"
mkdir -p "$output_dir"
install -m 755 target/aarch64-apple-darwin/release/bdeye "$output_dir/bdeye-macos-aarch64"
install -m 755 target/x86_64-apple-darwin/release/bdeye "$output_dir/bdeye-macos-x86_64"
install -m 755 target/x86_64-pc-windows-gnu/release/bdeye.exe "$output_dir/bdeye-windows-x86_64.exe"
install -m 755 target/x86_64-unknown-linux-gnu/release/bdeye "$output_dir/bdeye-linux-x86_64"

(
  cd "$output_dir"
  shasum -a 256 bdeye-macos-aarch64 bdeye-macos-x86_64 \
    bdeye-windows-x86_64.exe bdeye-linux-x86_64 > SHA256SUMS
)

echo "All four binaries are in $output_dir"
