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

# Keep incremental builds active even under CI=true (agent shells) and share a warm target
# directory per crate across worktrees so cross-target builds reuse compiled dependencies.
export CARGO_INCREMENTAL=1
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

# Linux builds link glibc 2.30 at most, so they run in every current Linux image.
targets=(aarch64-apple-darwin x86_64-apple-darwin x86_64-unknown-linux-gnu.2.30 aarch64-unknown-linux-gnu.2.30)
# Each crate and the systems it is built for: `apple`, `linux` or `all`.
crates=(macos:apple linux:linux daytona:all opensandbox:all boat:all joined:all)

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
    crate_target=${CARGO_TARGET_DIR:-"$cache_root/$crate"}
    (cd "$crate" && CARGO_TARGET_DIR="$crate_target" "${build[@]}" --profile "$profile" --locked --target "$zig_target")
    cp "$crate_target/$target/$profile/steery-adapter-$crate" "dist/$target/"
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
# Releases run side by side: tag the commit this build came from, never the default
# branch's tip, which another release may have moved.
commit=$(git rev-parse HEAD)
git fetch --quiet origin
[[ -n $(git branch -r --contains "$commit") ]] || { echo "release.sh: push $commit first" >&2; exit 1; }
# The signature is a file beside the manifest, which the release uploads with it.
python3 "$signer" sign-release --kind programs --channel https://github.com/steery-dev/adapters \
  --manifest dist/release/steery-programs.json --commit "$commit" --seq "$(git rev-list --count "$commit")"
# Pass --generate-notes and disable prompts so TTY runs never block waiting for title or notes input.
GH_PROMPT_DISABLED=1 gh release create "$tag" --title "$tag" --target "$commit" --generate-notes dist/release/* </dev/null
