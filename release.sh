#!/usr/bin/env bash
# Builds every adapter for the targets it runs on, packs them into a release
# (PROTOCOL.md §7.1 in steery-dev/sdk) and, with --publish, publishes it on GitHub.
# An operating system's adapter is built only for that system's targets; an adapter
# that makes hosts for every target.
#
#   ./release.sh <tag> [--publish] [--no-pack]
#
# Needs cargo-zigbuild and zig, the four targets installed with rustup, and `steery`
# on PATH (or STEERY=/path/to/steery) for the pack step; --publish also needs
# STEERY_RELEASE_SIGN: the path of Steery's release signer (release-sign.py), run on a Mac
# that holds a release key. Steery adds these adapters only from a signed release.
set -euo pipefail

usage() { echo "usage: $0 <tag> [--publish] [--no-pack]" >&2; exit 2; }
[[ $# -ge 1 ]] || usage
tag=$1; shift
publish=0 pack=1
for arg in "$@"; do
  case $arg in
    --publish) publish=1 ;;
    --no-pack) pack=0 ;;
    *) usage ;;
  esac
done
# A published release carries a signature, so a publish run needs the signer before it builds.
if [[ $publish -eq 1 ]]; then
  [[ -f ${STEERY_RELEASE_SIGN:-} ]] || { echo "release.sh: --publish needs STEERY_RELEASE_SIGN, the path of Steery's release signer" >&2; exit 1; }
  signer=$(cd "$(dirname "$STEERY_RELEASE_SIGN")" && pwd)/$(basename "$STEERY_RELEASE_SIGN")
fi

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"

# Keep incremental builds active for local dev; publish builds run clean without kache or
# incremental caches from a clean tree whose commit is on origin/main.
cargo_extra=()
publish_target_root=""
seq=""
preflight_sign() {
  local preflight_dir rc=0
  preflight_dir=$(mktemp -d "${TMPDIR:-/tmp}/steery-release-sign-preflight.XXXXXX")
  python3 -c '
import json, sys
with open(sys.argv[3], "w", encoding="utf-8") as fh:
    json.dump({
        "release": sys.argv[1],
        "programs": [{
            "id": "preflight",
            "kind": sys.argv[2],
            "files": {"aarch64-apple-darwin": {"archive": "preflight.tar.gz", "sha256": "0" * 64}},
        }],
    }, fh)
' "$tag" adapter "$preflight_dir/preflight.json"
  python3 "$signer" sign-release --kind programs --channel https://github.com/steery-dev/adapters \
    --manifest "$preflight_dir/preflight.json" --commit "$commit" --seq "$seq" \
    --out "$preflight_dir/preflight.sig" >/dev/null || rc=$?
  rm -rf "$preflight_dir"
  return "$rc"
}
if [[ $publish -eq 1 ]]; then
  [[ $pack -eq 1 ]] || { echo "release.sh: --publish needs the pack step" >&2; exit 2; }
  [[ -z $(git status --porcelain) ]] || { echo "release.sh: working tree is dirty; commit or clean before --publish" >&2; exit 1; }
  if [[ $(git rev-parse --is-shallow-repository) == true ]]; then
    echo "release.sh: cannot --publish from a shallow clone (git rev-list --count would collapse --seq); run git fetch --unshallow first" >&2
    exit 1
  fi
  commit=$(git rev-parse HEAD)
  git fetch --quiet origin
  git merge-base --is-ancestor "$commit" origin/main || { echo "release.sh: $commit is not an ancestor of origin/main" >&2; exit 1; }
  seq=$(git rev-list --count "$commit")
  # Verify the release key, authority chain, and signer command before compiling.
  preflight_sign
  publish_target_root=$(mktemp -d "${TMPDIR:-/tmp}/steery-adapters-release.XXXXXX")
  trap 'rm -rf "$publish_target_root"' EXIT
  export CARGO_INCREMENTAL=0
  export RUSTC_WRAPPER=""
  export CARGO_BUILD_RUSTC_WRAPPER=""
  unset CARGO_TARGET_DIR
  cargo_extra=(--config 'build.rustc-wrapper=""')
else
  export CARGO_INCREMENTAL=1
fi

# Linux builds link glibc 2.30 at most, so they run in every current Linux image.
targets=(aarch64-apple-darwin x86_64-apple-darwin x86_64-unknown-linux-gnu.2.30 aarch64-unknown-linux-gnu.2.30)

# Resolve the rust-toolchain.toml compiler through rustup and put its toolchain bin first
# on PATH so a Homebrew rustc/cargo earlier in PATH never shadows rustup's targets.
rustup_bin=""
if [[ ${RUSTUP+x} ]]; then
  if [[ -n "$RUSTUP" ]]; then
    rustup_bin=$(command -v "$RUSTUP" 2>/dev/null || true)
  fi
elif ! rustup_bin=$(command -v rustup 2>/dev/null); then
  for candidate in "${CARGO_HOME:-$HOME/.cargo}/bin/rustup" /opt/homebrew/opt/rustup/bin/rustup /usr/local/opt/rustup/bin/rustup; do
    if [[ -x "$candidate" ]]; then
      rustup_bin=$candidate
      break
    fi
  done
fi
if [[ -z "$rustup_bin" ]]; then
  echo "release.sh: rustup is missing; install rustup (https://rustup.rs) so release.sh can use rust-toolchain.toml" >&2
  exit 1
fi
unset RUSTUP_TOOLCHAIN CARGO RUSTC
if ! cargo_bin=$("$rustup_bin" which cargo) || [[ -z "$cargo_bin" ]]; then
  echo "release.sh: rustup could not resolve cargo for rust-toolchain.toml" >&2
  exit 1
fi
toolchain_bin=$(cd "$(dirname "$cargo_bin")" && pwd)
cargo_home_bin="${CARGO_HOME:-$HOME/.cargo}/bin"
case ":$PATH:" in
  *":$cargo_home_bin:"*) ;;
  *)
    if [[ -d "$cargo_home_bin" ]]; then
      PATH="$PATH:$cargo_home_bin"
    fi
    ;;
esac
export PATH="$toolchain_bin:$PATH"

installed_targets=$("$rustup_bin" target list --installed)
missing_targets=()
for zig_target in "${targets[@]}"; do
  target=${zig_target%.2.30}
  case $'\n'"$installed_targets"$'\n' in
    *$'\n'"$target"$'\n'*) ;;
    *) missing_targets+=("$target") ;;
  esac
done
if [[ ${#missing_targets[@]} -gt 0 ]]; then
  "$rustup_bin" target add "${missing_targets[@]}"
fi

profile=${STEERY_RELEASE_PROFILE:-ship}
if [[ -z "${STEERY_CARGO_CACHE_DIR:-}" ]]; then
  if [[ $(uname -s) == Darwin ]]; then
    cache_root="$HOME/Library/Caches/steery/cargo/adapters"
  else
    cache_root="${XDG_CACHE_HOME:-$HOME/.cache}/steery/cargo/adapters"
  fi
else
  cache_root=$STEERY_CARGO_CACHE_DIR
fi

# Each workspace crate and the systems it is built for: `apple`, `linux` or `all`.
crates=(macos:apple linux:linux daytona:all opensandbox:all boat:all joined:all)
if [[ $publish -eq 1 ]]; then
  workspace_target=$publish_target_root
else
  workspace_target=${CARGO_TARGET_DIR:-"$cache_root"}
fi

rm -rf dist
for zig_target in "${targets[@]}"; do
  target=${zig_target%.2.30}
  case $target in *-apple-darwin) os=apple ;; *) os=linux ;; esac
  mkdir -p "dist/$target"
  # zig 0.16 refuses the `-oso_prefix` rustc passes for Apple targets; a Mac links its own
  # targets with Apple's linker.
  build=(cargo zigbuild)
  [[ $os == apple && $(uname -s) == Darwin ]] && build=(cargo build)
  for entry in "${crates[@]}"; do
    crate=${entry%%:*} on=${entry#*:}
    [[ $on == all || $on == "$os" ]] || continue
    CARGO_TARGET_DIR="$workspace_target" "${build[@]}" ${cargo_extra[@]+"${cargo_extra[@]}"} --profile "$profile" --locked --target "$zig_target" -p "steery-adapter-$crate"
    cp "$workspace_target/$target/$profile/steery-adapter-$crate" "dist/$target/"
  done
done

[[ $pack -eq 1 ]] || exit 0
folders=()
for zig_target in "${targets[@]}"; do
  target=${zig_target%.2.30}
  folders+=("$target=dist/$target")
done
"${STEERY:-steery}" programs pack --release "$tag" --out dist/release "${folders[@]}"

[[ $publish -eq 1 ]] || exit 0
# The signature is a file beside the manifest, which the release uploads with it.
python3 "$signer" sign-release --kind programs --channel https://github.com/steery-dev/adapters \
  --manifest dist/release/steery-programs.json --commit "$commit" --seq "$seq"
# Pass --generate-notes and disable prompts so TTY runs never block waiting for title or notes input.
GH_PROMPT_DISABLED=1 gh release create "$tag" --title "$tag" --target "$commit" --generate-notes dist/release/* </dev/null
