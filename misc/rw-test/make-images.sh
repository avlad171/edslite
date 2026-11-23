#!/bin/sh
# Builds the read-write test images in a throwaway Linux VM (see guest-make-images.sh for the list).
# Usage: make-images.sh [outdir]   (default: <repo>/scratchpad/images)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$HERE/../../scratchpad/images}
mkdir -p "$OUT"; cd "$OUT"; rm -f ./*.img ./*.manifest ./*.info ./*.key ./*.meta
for spec in luks-512:64 luks-4k:64 luks-lvm:128 luks-dirty:64 dirty-ext4:64 dirty-1k:32 dirty-dj:64 dirty-ext3:64; do
  truncate -s "${spec#*:}m" "${spec%%:*}.img"
done
python3 "$HERE/../vm/run-vm.py" --out "$OUT" --timeout 1200 \
  --disk luks-512.img --disk luks-4k.img --disk luks-lvm.img --disk luks-dirty.img \
  --disk dirty-ext4.img --disk dirty-1k.img --disk dirty-dj.img --disk dirty-ext3.img \
  "$HERE/guest-make-images.sh"
ls -la "$OUT"
