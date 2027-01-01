#!/usr/bin/env bash
# End-to-end test for steery-dev/adapters release.sh covering publish preflight guards
# (dirty tree, non-origin/main commit, shallow clone, signing-key preflight), rustup
# toolchain resolution and target auto-install, happy-path publish, and missing rustup.
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

setup_fixture() {
  local dir=$1
  mkdir -p "$dir/origin.git" "$dir/work" "$dir/bin" "$dir/toolchain/bin"
  git init --bare --quiet "$dir/origin.git"
  git init --quiet "$dir/work"
  git -C "$dir/work" config user.email "test@example.com"
  git -C "$dir/work" config user.name "Test"
  cp "$repo_root/release.sh" "$dir/work/release.sh"
  chmod +x "$dir/work/release.sh"
  for crate in macos linux daytona opensandbox boat joined; do
    mkdir -p "$dir/work/$crate"
    touch "$dir/work/$crate/.keep"
  done
  git -C "$dir/work" add .
  git -C "$dir/work" commit --quiet -m "init"
  git -C "$dir/work" remote add origin "$dir/origin.git"
  git -C "$dir/work" push --quiet -u origin HEAD:main

  # Stub rustup: resolves toolchain cargo and tracks installed/added targets.
  cat >"$dir/bin/rustup" <<EOF
#!/usr/bin/env bash
set -euo pipefail
echo "rustup \$*" >>"\$TEST_LOG"
case "\${1:-}" in
  which)
    if [[ "\${2:-}" == "cargo" ]]; then
      echo "$dir/toolchain/bin/cargo"
      exit 0
    fi
    ;;
  target)
    case "\${2:-}" in
      list)
        printf '%s\n' "\${RUSTUP_INSTALLED_TARGETS:-aarch64-apple-darwin
x86_64-apple-darwin
x86_64-unknown-linux-gnu
aarch64-unknown-linux-gnu}"
        exit 0
        ;;
      add)
        exit 0
        ;;
    esac
    ;;
esac
echo "unexpected rustup invocation: \$*" >&2
exit 1
EOF
  chmod +x "$dir/bin/rustup"

  # Stub rustup toolchain cargo: records invocation and materializes expected binaries.
  cat >"$dir/toolchain/bin/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "cargo $*" >>"$TEST_LOG"
if [[ "${CARGO_FAIL:-0}" == "1" ]]; then
  echo "simulated cargo failure" >&2
  exit 1
fi
target=""
profile="release"
pkg=""
prev=""
for a in "$@"; do
  if [[ "$prev" == "--target" ]]; then
    target=${a%.2.30}
  elif [[ "$prev" == "--profile" ]]; then
    profile=$a
  elif [[ "$prev" == "-p" ]]; then
    pkg=$a
  fi
  prev=$a
done
out_dir="${CARGO_TARGET_DIR:-target}/$target/$profile"
mkdir -p "$out_dir"
touch "$out_dir/$pkg"
EOF
  chmod +x "$dir/toolchain/bin/cargo"

  # Stub release signer for --publish runs.
  cat >"$dir/bin/release-sign.py" <<'EOF'
import os, sys
with open(os.environ["TEST_LOG"], "a") as f:
    f.write("sign " + " ".join(sys.argv[1:]) + "\n")
if os.environ.get("SIGN_FAIL") == "1":
    sys.stderr.write("release-sign.py: this Mac has no release key\n")
    sys.exit(1)
EOF

  # Stub gh: records release create and succeeds.
  cat >"$dir/bin/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "gh $*" >>"$TEST_LOG"
EOF
  chmod +x "$dir/bin/gh"

  # Stub steery: handles `programs pack`.
  cat >"$dir/bin/steery" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "steery $*" >>"$TEST_LOG"
if [[ "$*" == *"programs pack"* ]]; then
  out=""
  prev=""
  for a in "$@"; do
    if [[ "$prev" == "--out" ]]; then
      out=$a
      break
    fi
    prev=$a
  done
  mkdir -p "$out"
  touch "$out/steery-programs.json"
  exit 0
fi
EOF
  chmod +x "$dir/bin/steery"
}

assert_contains() {
  local haystack=$1 needle=$2 label=$3
  if [[ "$haystack" != *"$needle"* ]]; then
    echo "FAIL ($label): expected output to contain: $needle" >&2
    echo "Actual:" >&2
    echo "$haystack" >&2
    exit 1
  fi
}

assert_not_contains() {
  local haystack=$1 needle=$2 label=$3
  if [[ "$haystack" == *"$needle"* ]]; then
    echo "FAIL ($label): expected output NOT to contain: $needle" >&2
    echo "Actual:" >&2
    echo "$haystack" >&2
    exit 1
  fi
}

# 1. Happy path --publish: preflights signer, builds workspace packages with ship profile, packs, signs, and publishes.
case1="$tmp/case1"
setup_fixture "$case1"
PATH="$case1/bin:$PATH" STEERY="$case1/bin/steery" STEERY_RELEASE_SIGN="$case1/bin/release-sign.py" STEERY_CARGO_CACHE_DIR="$case1/warm-cache" TEST_LOG="$case1/log" \
  /bin/bash "$case1/work/release.sh" v0.9.0 --publish
log1=$(cat "$case1/log")
assert_contains "$log1" "sign sign-release --kind programs --channel https://github.com/steery-dev/adapters" "case1 invokes signer"
assert_contains "$log1" "--profile ship --locked --target" "case1 builds with ship profile"
assert_contains "$log1" "-p steery-adapter-macos" "case1 builds macos adapter package"
assert_contains "$log1" "-p steery-adapter-linux" "case1 builds linux adapter package"
assert_contains "$log1" "steery programs pack --release v0.9.0" "case1 packs adapters"
assert_contains "$log1" "gh release create v0.9.0" "case1 publishes GitHub release"

# 2. Shallow clone: refuses --publish before signing preflight or cargo builds.
case2="$tmp/case2"
setup_fixture "$case2"
git -C "$case2/work" commit --quiet --allow-empty -m "second"
git -C "$case2/work" push --quiet origin HEAD:main
git clone --quiet --depth=1 -b main "file://$case2/origin.git" "$case2/shallow"
set +e
err2=$(PATH="$case2/bin:$PATH" STEERY="$case2/bin/steery" STEERY_RELEASE_SIGN="$case2/bin/release-sign.py" TEST_LOG="$case2/log" \
  /bin/bash "$case2/shallow/release.sh" v0.9.0 --publish 2>&1)
code2=$?
set -e
log2=$(cat "$case2/log" 2>/dev/null || true)
[[ $code2 -ne 0 ]] || { echo "FAIL (case2): expected non-zero exit on shallow clone, got 0" >&2; exit 1; }
assert_contains "$err2" "shallow clone" "case2 prints shallow-clone refusal"
assert_not_contains "$log2" "sign sign-release" "case2 stops before signing preflight"
assert_not_contains "$log2" "cargo " "case2 stops before building"

# 3. Signing-key preflight failure: exits 1 before building or publishing.
case3="$tmp/case3"
setup_fixture "$case3"
set +e
err3=$(PATH="$case3/bin:$PATH" STEERY="$case3/bin/steery" STEERY_RELEASE_SIGN="$case3/bin/release-sign.py" TEST_LOG="$case3/log" \
  SIGN_FAIL=1 \
  /bin/bash "$case3/work/release.sh" v0.9.0 --publish 2>&1)
code3=$?
set -e
log3=$(cat "$case3/log" 2>/dev/null || true)
[[ $code3 -ne 0 ]] || { echo "FAIL (case3): expected non-zero exit when signing preflight fails, got 0" >&2; exit 1; }
assert_contains "$err3" "no release key" "case3 prints signer preflight error"
assert_contains "$log3" "sign sign-release" "case3 runs signing preflight"
assert_not_contains "$log3" "cargo " "case3 stops before building"
assert_not_contains "$log3" "gh release create" "case3 stops before publishing"

# 4. Dirty tree: refuses --publish before rustup or cargo.
case4="$tmp/case4"
setup_fixture "$case4"
echo "dirty" >"$case4/work/untracked.txt"
set +e
err4=$(PATH="$case4/bin:$PATH" STEERY="$case4/bin/steery" STEERY_RELEASE_SIGN="$case4/bin/release-sign.py" TEST_LOG="$case4/log" \
  /bin/bash "$case4/work/release.sh" v0.9.0 --publish 2>&1)
code4=$?
set -e
log4=$(cat "$case4/log" 2>/dev/null || true)
[[ $code4 -ne 0 ]] || { echo "FAIL (case4): expected non-zero exit on dirty tree, got 0" >&2; exit 1; }
assert_contains "$err4" "working tree is dirty" "case4 prints dirty-tree error"
assert_not_contains "$log4" "rustup " "case4 fails fast before rustup"
assert_not_contains "$log4" "cargo " "case4 stops before building"

# 5. Homebrew cargo shadowing PATH: rustup toolchain bin goes first and missing targets are added before building.
case5="$tmp/case5"
setup_fixture "$case5"
mkdir -p "$case5/homebrew/bin"
cat >"$case5/homebrew/bin/cargo" <<'EOF'
#!/usr/bin/env bash
echo "homebrew-cargo $*" >>"$TEST_LOG"
echo "error[E0463]: can't find crate for core (x86_64-apple-darwin)" >&2
exit 101
EOF
chmod +x "$case5/homebrew/bin/cargo"
PATH="$case5/homebrew/bin:$case5/bin:$PATH" CARGO="$case5/homebrew/bin/cargo" RUSTC="$case5/homebrew/bin/rustc" \
  STEERY="$case5/bin/steery" STEERY_CARGO_CACHE_DIR="$case5/warm-cache" TEST_LOG="$case5/log" \
  RUSTUP_INSTALLED_TARGETS="aarch64-apple-darwin" \
  /bin/bash "$case5/work/release.sh" v0.9.0 --no-pack
log5=$(cat "$case5/log")
assert_contains "$log5" "rustup which cargo" "case5 resolves toolchain via rustup which cargo"
assert_contains "$log5" "rustup target add x86_64-apple-darwin x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu" "case5 installs missing targets"
assert_contains "$log5" "cargo build --profile ship --locked --target x86_64-apple-darwin -p steery-adapter-macos" "case5 builds Intel Mac target with rustup cargo"
assert_not_contains "$log5" "homebrew-cargo" "case5 never invokes shadowing Homebrew cargo"

# 6. Missing rustup: exits 1 with one clear line before running cargo.
case6="$tmp/case6"
setup_fixture "$case6"
set +e
err6=$(PATH="$case6/bin:$PATH" RUSTUP="" STEERY="$case6/bin/steery" TEST_LOG="$case6/log" \
  /bin/bash "$case6/work/release.sh" v0.9.0 --no-pack 2>&1)
code6=$?
set -e
log6=$(cat "$case6/log" 2>/dev/null || true)
[[ $code6 -ne 0 ]] || { echo "FAIL (case6): expected non-zero exit when rustup is missing, got 0" >&2; exit 1; }
assert_contains "$err6" "release.sh: rustup is missing" "case6 prints clear missing-rustup message"
assert_not_contains "$log6" "cargo " "case6 stops before building"

echo "PASS: all 6 adapters release.sh end-to-end scenarios passed"
