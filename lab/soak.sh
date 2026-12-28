#!/bin/bash
set -u
seconds=${1:-600}
L=/tmp/soak
rm -rf "$L"
mkdir -p "$L/agents" "$L/config"
export XDG_CONFIG_HOME=$L/config
gluepit init --dir "$L/files" >/dev/null
gluepit serve --listen 127.0.0.1:8099 --max-bytes 1GiB --max-requests 4000000000 --max-time 2h 2>"$L/err" &
sleep 1
pid=$(pgrep -u "$(id -u)" -f 'gluepit serve' | head -1)
for n in $(seq 1 100); do
  for k in 1 2; do
    bash /lab/agent.sh http://127.0.0.1:8099 "127.0.1.$n" 0 "$L/agents/$n-$k.out" &
  done
done
printf '%6s %10s %10s %6s %12s %10s\n' seconds rss_KiB peak_KiB fds written_B pages
for t in $(seq 30 30 "$seconds"); do
  sleep 30
  printf '%6s %10s %10s %6s %12s %10s\n' "$t" "$(awk '/VmRSS/{print $2}' /proc/"$pid"/status)" "$(awk '/VmHWM/{print $2}' /proc/"$pid"/status)" "$(ls /proc/"$pid"/fd | wc -l)" "$(awk '/^write_bytes/{print $2}' /proc/"$pid"/io)" "$(cat "$L"/agents/*.out | awk '$1==200{n++} END{print n+0}')"
done
pkill -u "$(id -u)" -f agent.sh
pkill -u "$(id -u)" curl
pkill -u "$(id -u)" -f 'gluepit serve'
