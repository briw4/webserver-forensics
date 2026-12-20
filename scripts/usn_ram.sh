#!/bin/bash
M="$1"; shift
[ -r "$M" ] && [ $# -gt 0 ] || { echo "Usage: bash usn_ram.sh <memory_dump> <name1> [name2 ...]"; exit 1; }

read_at() { od -An -j "$1" -N "$2" -t "$3" "$M" | tr -d ' '; }

for f in "$@"; do
  pat=$(printf "%s" "$f" | sed 's/./&\\x00/g')
  grep -obUaP "$pat" "$M" | cut -d: -f1 | while read -r o; do
    s=$((o-60))
    [ "$(read_at $((s+4)) 2 u2)" = 2 ] || continue
    mft=$(read_at $((s+8)) 4 u4); seq=$(read_at $((s+14)) 2 u2)
    par=$(read_at $((s+16)) 4 u4); ft=$(read_at $((s+32)) 8 u8); rs=$(read_at $((s+40)) 4 x4)
    echo "$(date -u -d @$((ft/10000000-11644473600)) '+%F %T') | $f | MFT $mft-$seq | parent $par | reason 0x$rs"
  done
done | sort -u
