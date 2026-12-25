#!/usr/bin/env bash
# Pack every npm package, then run the launcher against the local release binary.
# Usage: from anywhere, after `cargo build --release --locked`.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

os="$(uname -s)"
mach="$(uname -m)"
ext=""
case "$os" in
  Linux)
    case "$mach" in
      x86_64) id=linux-x64 ;;
      aarch64|arm64) id=linux-arm64 ;;
      *) echo "unsupported linux $mach"; exit 1 ;;
    esac
    ;;
  Darwin)
    case "$mach" in
      x86_64) id=darwin-x64 ;;
      arm64) id=darwin-arm64 ;;
      *) echo "unsupported darwin $mach"; exit 1 ;;
    esac
    ;;
  MINGW*|MSYS*|CYGWIN*)
    id=windows-x64
    ext=".exe"
    ;;
  *)
    echo "unsupported $os $mach"
    exit 1
    ;;
esac

ver="$(grep -m 1 '^version = ' Cargo.toml | cut -d '"' -f 2)"
export VER="$ver"

node -e '
const fs = require("fs");
const pkg = JSON.parse(fs.readFileSync("npm/velum/package.json", "utf8"));
if (pkg.name !== "@iron_adamant/velum") throw new Error("pkg name");
if (pkg.dependencies && Object.keys(pkg.dependencies).length) throw new Error("dependencies");
const optional = Object.keys(pkg.optionalDependencies || {}).sort();
const expect = [
  "@iron_adamant/velum-darwin-arm64",
  "@iron_adamant/velum-darwin-x64",
  "@iron_adamant/velum-linux-arm64",
  "@iron_adamant/velum-linux-x64",
  "@iron_adamant/velum-windows-x64",
];
if (optional.join("\n") !== expect.join("\n")) throw new Error("optionalDependencies");
const ver = process.env.VER;
if (pkg.version !== ver) throw new Error("version");
' 

stage="$(mktemp -d)"
out="$(mktemp -d)"
work=""
cleanup() { rm -rf "$stage" "$out" ${work:+"$work"}; }
trap cleanup EXIT

cp -a "$root/npm/." "$stage/"
pkg="velum-${id}"
for stem in velum; do
  src="target/release/${stem}${ext}"
  if [ ! -f "$src" ]; then
    echo "missing $src. Run: cargo build --release --locked"
    exit 1
  fi
  cp "$src" "$stage/$pkg/${stem}${ext}"
  if [ -z "$ext" ]; then
    chmod +x "$stage/$pkg/${stem}${ext}"
  fi
done

shopt -s nullglob
dirs=("$stage"/velum "$stage"/velum-*)
if [ "${#dirs[@]}" -ne 6 ]; then
  echo "expected 6 npm packages, found ${#dirs[@]}"
  exit 1
fi
for dir in "${dirs[@]}"; do
  npm pack --quiet --pack-destination "$out" "$dir" >/dev/null
done

main_tgz="$out/iron_adamant-velum-${ver}.tgz"
plat_tgz="$out/iron_adamant-${pkg}-${ver}.tgz"
test -f "$main_tgz"
test -f "$plat_tgz"
main_list="$(tar -tzf "$main_tgz")"
plat_list="$(tar -tzf "$plat_tgz")"
[[ "$main_list" == *"package/bin/velum.js"* ]]
[[ "$plat_list" == *"package/velum${ext}"* ]]

work="$(mktemp -d)"
mkdir -p "$work/node_modules/@iron_adamant"
tar -xzf "$main_tgz" -C "$work/node_modules/@iron_adamant"
mv "$work/node_modules/@iron_adamant/package" "$work/node_modules/@iron_adamant/velum"
tar -xzf "$plat_tgz" -C "$work/node_modules/@iron_adamant"
mv "$work/node_modules/@iron_adamant/package" "$work/node_modules/@iron_adamant/$pkg"

launcher="$work/node_modules/@iron_adamant/velum/bin/velum.js"
help="$(node "$launcher" --help)"
[[ "$help" == *"zero-dependency Rust security and protocol foundation"* ]]

ready="$(node "$launcher" ready --json)"
[[ "$ready" == *'"ready":true'* ]]
[[ "$ready" == *'"tool":"velum"'* ]]

echo "npm pack ok ($pkg)"
