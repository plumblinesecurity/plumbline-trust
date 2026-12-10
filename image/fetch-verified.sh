#!/bin/sh
# usage: fetch-verified <owner/repo> <tag> <asset> <checksums-asset> <binary-name>
set -eu
repo=$1 tag=$2 asset=$3 sums=$4 bin=$5
base="https://github.com/$repo/releases/download/$tag"
d=$(mktemp -d); cd "$d"
curl -fsSLO "$base/$asset"
curl -fsSLO "$base/$sums"
grep " \*\?$asset\$" "$sums" | sha256sum -c -
case "$asset" in
  *.tar.gz) tar -xzf "$asset" "$bin" && install -m 0755 "$bin" /usr/local/bin/"$bin" ;;
  *)        install -m 0755 "$asset" /usr/local/bin/"$bin" ;;
esac
cd / && rm -rf "$d"
