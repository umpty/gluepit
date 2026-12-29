#!/bin/bash
base=$1
ip=$2
extra=()
if [ -n "${XFF:-}" ]; then extra+=(-H "X-Forwarded-For: $XFF"); fi
if [ -n "${HDR:-}" ]; then extra+=(-H "$HDR"); fi
steps=${3:-0}
out=${4:-/dev/null}
page=$(curl -s -m 20 "${extra[@]}" --interface "$ip" "$base/backup-archive/")
note=$(printf '%s' "$page" | grep -o '/backup-archive/[0-9a-f]\{12\}/' | head -1)
if [ -z "$note" ]; then
  echo "0 0" >>"$out"
  exit 3
fi
at=$note
count=0
while :; do
  tmp=$(mktemp)
  code=$(curl -s -m 60 "${extra[@]}" --interface "$ip" -o "$tmp" -w '%{http_code}' "$base$at")
  size=$(wc -c <"$tmp")
  echo "$code $size" >>"$out"
  count=$((count + 1))
  if [ "$code" = 503 ]; then
    rm -f "$tmp"
    sleep 2
    continue
  fi
  if [ "$code" != 200 ]; then
    rm -f "$tmp"
    break
  fi
  next=$(grep -o 'href="[a-z]*-[0-9a-f]\{4\}/"' "$tmp" | sed -n "$((count % 30 + 1))p" | sed 's/href="//;s/"//')
  rm -f "$tmp"
  at="$at$next"
  if [ ${#at} -gt 1500 ]; then
    at=$note
  fi
  if [ "$steps" -gt 0 ] && [ "$count" -ge "$steps" ]; then
    break
  fi
done
