#!/bin/bash
set -u
L=/tmp/lab
rm -rf "$L"
mkdir -p "$L/site" "$L/nt" "$L/config" "$L/agents" "$L/home"
export XDG_CONFIG_HOME=$L/config XDG_DATA_HOME=$L/home XDG_STATE_HOME=$L/home
failed=0
ok() {
  if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; failed=1; fi
}
count() { grep -c "$1" "$2" 2>/dev/null || true; }
stop_all() { pkill -u "$(id -u)" -f 'gluepit serve' 2>/dev/null; sleep 1; }

gluepit init --dir "$L/files" >/dev/null
note=$(gluepit check --json | sed 's/.*"note":"\([^"]*\)".*/\1/')
echo "gluepit $(gluepit --version), note path made"

cat >"$L/site/index.html" <<EOT
<!DOCTYPE html><html><body>the real site <a href="/about.html">about</a>
$(cat "$L/files/bait.html")
<script type="speculationrules">{"prefetch":[{"where":{"href_matches":"/*"},"eagerness":"immediate"}]}</script>
</body></html>
EOT
echo "<html><body>about us</body></html>" >"$L/site/about.html"
cp "$L/files/robots.txt" "$L/site/robots.txt"

sed 's/access_log off;/access_log \/tmp\/lab\/a.log sp;/' "$L/files/nginx.conf" >"$L/nginx-lab.conf"
cat >"$L/nginx.conf" <<EOT
daemon on;
pid $L/nginx.pid;
error_log $L/nginx-error.log;
events { worker_connections 4096; }
http {
  access_log $L/access.log combined;
  log_format sp '\$remote_addr "\$request" \$status "\$http_sec_purpose" "\$http_user_agent"';
  client_body_temp_path $L/nt/b; proxy_temp_path $L/nt/p; fastcgi_temp_path $L/nt/f; uwsgi_temp_path $L/nt/u; scgi_temp_path $L/nt/s;
  server { listen 127.0.0.1:8081; root $L/site; location = /login { return 200 "ok\n"; } }
  server { listen 127.0.0.1:8082; root $L/site; include $L/nginx-lab.conf; }
  server { listen 127.0.0.1:8084; root $L/site; access_log $L/static.log combined; include $L/files/nginx-static.conf; }
}
EOT
nginx -c "$L/nginx.conf" -e "$L/nginx-error.log"
sleep 1
ok "nginx answers" '[ "$(curl -s -o /dev/null -w %{http_code} http://127.0.0.1:8081/)" = 200 ]'

echo
echo "== drop-in files: nginx sends only the bait folder to gluepit =="
gluepit serve --listen 127.0.0.1:8099 --trusted-proxy 127.0.0.1 --verbose 2>"$L/a.err" &
sleep 1
chrome() { chromium --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --mute-audio --user-data-dir="$L/chrome" --virtual-time-budget=6000 --dump-dom "$1" 2>/dev/null; }
chrome http://127.0.0.1:8082/ >"$L/dom.html"
ok "a real browser engine renders the site" 'grep -q "the real site" "$L/dom.html"'
chrome http://127.0.0.1:8082/backup-archive/ >"$L/dom-bait.html"
ok "a person who types the bait address sees the 403 page" 'grep -q "403 Forbidden" "$L/dom-bait.html"'
sleep 2
ok "the browser, with prefetch rules for every link, is not caught" '[ "$(count ": caught " "$L/a.err")" = 0 ]'
echo "info  bait requests seen by nginx from the browser: $(grep -c 'backup-archive' "$L/a.log") (Sec-Purpose: $(grep 'backup-archive' "$L/a.log" | awk -F'"' '{print $4}' | sort -u | tr '\n' ' '))"

code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8082/backup-archive/)
ok "curl as a scanner gets 403 and stops" '[ "$code" = 403 ]'
wget -q -r -l 3 -np -P "$L/crawl" http://127.0.0.1:8082/ 2>/dev/null
ok "wget -r, which reads robots.txt, never asks for the bait" '[ "$(grep Wget "$L/a.log" | grep -c backup-archive)" = 0 ] && [ -f "$L/crawl/127.0.0.1:8082/about.html" ]'
ok "and is not caught" '[ "$(count ": caught " "$L/a.err")" = 0 ]'
wget -q -r -l 3 -np -e robots=off -P "$L/crawl2" http://127.0.0.1:8082/ 2>/dev/null
ok "wget -r that ignores robots.txt asks for the bait" '[ "$(grep Wget "$L/a.log" | grep -c backup-archive)" -ge 1 ]'
ok "and, finding no link in the error page, is not caught" '[ "$(count ": caught " "$L/a.err")" = 0 ]'

bash /lab/agent.sh http://127.0.0.1:8082 127.0.0.5 6 "$L/agent1.out"
ok "the agent that follows the bait and the note is in the endless folders" '[ "$(grep -c "^200 " "$L/agent1.out")" = 6 ]'
ok "and is caught once, with its own address (via X-Forwarded-For)" '[ "$(count ": caught " "$L/a.err")" = 1 ] && grep -q "caught 127.0.0.5 (forwarded-for address)" "$L/a.err" && ! grep ": caught" "$L/a.err" | grep -q warning'
bash /lab/agent.sh http://127.0.0.1:8082 127.0.0.5 3 "$L/agent1b.out"
ok "the same agent again is not alerted again" '[ "$(count ": caught " "$L/a.err")" = 1 ]'
code=$(curl -s -o /dev/null -w '%{http_code}' --interface 127.0.0.9 "http://127.0.0.1:8082$note")
ok "the note without the bait gives 404 and catches nobody" '[ "$code" = 404 ] && [ "$(count ": caught " "$L/a.err")" = 1 ]'
ok "the caught agent still reaches the real site" '[ "$(curl -s --interface 127.0.0.5 http://127.0.0.1:8082/about.html)" = "<html><body>about us</body></html>" ]'
stop_all

echo
echo "== what the trap costs the owner, with the default limits =="
touch "$L/marker"
cp "$L/files/nginx.conf" "$L/nginx-lab.conf"
nginx -c "$L/nginx.conf" -e "$L/nginx-error.log" -s reload
sleep 1
alog_before=$(stat -c %s "$L/a.log")
gluepit serve --listen 127.0.0.1:8099 --trusted-proxy 127.0.0.1 2>"$L/b.err" &
sleep 1
gpid=$(pgrep -u "$(id -u)" -f 'gluepit serve' | head -1)
maxconns=0
sample() {
  local rss hwm fds thr wr nrss disk rx r200 r503 conns
  rss=$(awk '/VmRSS/{print $2}' /proc/"$gpid"/status)
  hwm=$(awk '/VmHWM/{print $2}' /proc/"$gpid"/status)
  fds=$(ls /proc/"$gpid"/fd | wc -l)
  thr=$(awk '/Threads/{print $2}' /proc/"$gpid"/status)
  wr=$(awk '/^write_bytes/{print $2}' /proc/"$gpid"/io)
  nrss=0
  for p in $(pgrep -u "$(id -u)" nginx); do nrss=$((nrss + $(awk '/VmRSS/{print $2}' /proc/"$p"/status))); done
  rx=$(cat "$L"/agents/*.out 2>/dev/null | awk '{s+=$2} END{print s+0}')
  r200=$(cat "$L"/agents/*.out 2>/dev/null | awk '$1==200{n++} END{print n+0}')
  r503=$(cat "$L"/agents/*.out 2>/dev/null | awk '$1==503{n++} END{print n+0}')
  conns=$(ss -tn state established '( sport = :8099 )' 2>/dev/null | tail -n +2 | wc -l)
  [ "$conns" -gt "$maxconns" ] && maxconns=$conns
  printf '%-9s gluepit rss=%6s KiB peak=%6s KiB fds=%4s threads=%3s written=%s B | nginx rss=%6s KiB | agents got %s B in %s pages, %s x 503 | trap connections=%s\n' "$1" "$rss" "$hwm" "$fds" "$thr" "$wr" "$nrss" "$rx" "$r200" "$r503" "$conns"
}
sample idle
echo "starting 100 agents with two connections each, one address per agent: 200 trap connections asked for, 64 allowed"
for n in $(seq 1 100); do
  for k in 1 2; do
    bash /lab/agent.sh http://127.0.0.1:8082 "127.0.1.$n" 0 "$L/agents/$n-$k.out" &
  done
done
for t in 15 45 75 105 135; do
  sleep $((t == 15 ? 15 : 30))
  sample "${t}s"
done
echo "what the process holds open at the peak:"
ls -l /proc/"$gpid"/fd | awk 'NR>1{print $NF}' | sed 's/[0-9]\+//g' | sort | uniq -c
echo "adding 150 more agents"
for n in $(seq 1 150); do
  for k in 1 2; do
    bash /lab/agent.sh http://127.0.0.1:8082 "127.0.2.$n" 0 "$L/agents/b$n-$k.out" &
  done
done
sleep 30
sample "165s"
pkill -u "$(id -u)" -f agent.sh
pkill -u "$(id -u)" curl
sleep 12
sample "after"
ok "the agents were in the trap" '[ "$(cat "$L"/agents/*.out | awk '"'"'$1==200{n++} END{print n+0}'"'"')" -gt 500 ]'
ok "never more than 64 trap connections at once (most seen: $maxconns)" '[ "$maxconns" -le 64 ]'
echo "info  log of gluepit after all of it: $(stat -c %s "$L/b.err") bytes, $(wc -l <"$L/b.err") lines"
ok "gluepit logged one alert per agent address and nothing per request" '[ "$(count ": caught " "$L/b.err")" = 250 ] && [ "$(wc -l <"$L/b.err")" -lt 270 ]'
ok "nginx logged none of the trapped requests (access_log off in the file)" '[ "$(stat -c %s "$L/a.log")" = "$alog_before" ]'
stop_all

echo
echo "== the limits per client =="
gluepit serve --listen 127.0.0.1:8097 --drip 0s --max-bytes 1MiB --max-requests 1000000 2>"$L/c.err" &
sleep 1
rm -f "$L/bytes.out"
bash /lab/agent.sh http://127.0.0.1:8097 127.0.0.1 0 "$L/bytes.out"
total=$(awk '$1==200{s+=$2} END{print s+0}' "$L/bytes.out")
echo "info  byte limit 1 MiB: the agent received $total bytes in $(grep -c '^200 ' "$L/bytes.out") pages, then $(tail -1 "$L/bytes.out" | cut -d' ' -f1)"
ok "the byte limit holds" '[ "$total" -le 1048576 ] && [ "$total" -gt 900000 ] && [ "$(tail -1 "$L/bytes.out" | cut -d" " -f1)" = 403 ]'
stop_all
gluepit serve --listen 127.0.0.1:8097 --drip 0s --max-requests 50 2>"$L/c.err" &
sleep 1
rm -f "$L/req.out"
bash /lab/agent.sh http://127.0.0.1:8097 127.0.0.1 0 "$L/req.out"
ok "the request limit holds (50 pages, then 403)" '[ "$(grep -c "^200 " "$L/req.out")" = 50 ] && [ "$(tail -1 "$L/req.out" | cut -d" " -f1)" = 403 ]'
stop_all
gluepit serve --listen 127.0.0.1:8097 --drip 100ms --max-time 10s 2>"$L/c.err" &
sleep 1
rm -f "$L/time.out"
start=$(date +%s)
bash /lab/agent.sh http://127.0.0.1:8097 127.0.0.1 0 "$L/time.out"
took=$(($(date +%s) - start))
echo "info  time limit 10 s: the agent was let go after $took s"
ok "the time limit holds" '[ "$took" -ge 9 ] && [ "$took" -le 14 ] && [ "$(tail -1 "$L/time.out" | cut -d" " -f1)" = 403 ]'
ok "one closing line in the log, one alert" '[ "$(count "trap closed" "$L/c.err")" = 1 ] && [ "$(count ": caught " "$L/c.err")" = 1 ]'
stop_all

echo
echo "== a flood of unfinished requests next to real visitors, gluepit in front of the site =="
gluepit serve --listen 127.0.0.1:8080 --upstream 127.0.0.1:8081 2>"$L/d.err" &
sleep 1
gpid=$(pgrep -u "$(id -u)" -f 'gluepit serve' | head -1)
python3 /lab/flood.py 127.0.0.1 8080 127.0.0.2 12 1000 >"$L/flood.out" &
fpid=$!
sleep 3
bad=0
slowest=0
for i in $(seq 1 60); do
  out=$(curl -s -o /dev/null -w '%{http_code} %{time_total}' --interface 127.0.0.3 http://127.0.0.1:8080/)
  login=$(curl -s -d user=a -w '%{http_code}' -o /dev/null --interface 127.0.0.3 http://127.0.0.1:8080/login)
  [ "${out%% *}" = 200 ] && [ "$login" = 200 ] || bad=$((bad + 1))
  t=${out##* }
  slowest=$(awk -v a="$slowest" -v b="$t" 'BEGIN{print (b > a) ? b : a}')
  sleep 0.1
done
held=0
for i in 1 2 3 4 5; do
  now=$(ss -tn state established '( sport = :8080 )' | awk 'NR>1{split($4,a,":"); print a[1]}' | grep -c '^127.0.0.2$')
  [ "$now" -gt "$held" ] && held=$now
  sleep 0.5
done
echo "info  most connections held from the flooding address at once: $held (limit 128); gluepit rss $(awk '/VmRSS/{print $2}' /proc/"$gpid"/status) KiB, fds $(ls /proc/"$gpid"/fd | wc -l)"
wait "$fpid"
cat "$L/flood.out"
echo "info  60 visitors and 60 sign-ins during the flood: $bad failed, slowest page $slowest s"
ok "real visitors and a sign-in were served during the flood" '[ "$bad" = 0 ]'
ok "the flooding address held at most 128 connections" '[ "$held" -le 130 ]'
stop_all

echo
echo "== caddy sends only the bait folder to gluepit =="
gluepit serve --listen 127.0.0.1:8099 --trusted-proxy 127.0.0.1 2>"$L/e.err" &
cat >"$L/Caddyfile" <<EOT
{
  admin off
  auto_https off
}
:8083 {
$(sed 's/^/  /' "$L/files/caddy.conf")
  handle {
    root * $L/site
    file_server
  }
}
:8085 {
$(sed 's/^/  /' "$L/files/caddy-static.conf")
  handle {
    root * $L/site
    file_server
  }
}
EOT
caddy start --config "$L/Caddyfile" --adapter caddyfile >"$L/caddy.out" 2>&1
sleep 2
ok "caddy serves the site" 'curl -s http://127.0.0.1:8083/ | grep -q "the real site"'
ok "caddy sends the bait to gluepit" '[ "$(curl -s -o /dev/null -w %{http_code} http://127.0.0.1:8083/backup-archive/)" = 403 ]'
bash /lab/agent.sh http://127.0.0.1:8083 127.0.0.6 4 "$L/agent2.out"
ok "the agent behind caddy is caught with its own address" '[ "$(count ": caught " "$L/e.err")" = 1 ] && grep -q "caught 127.0.0.6 (forwarded-for address)" "$L/e.err"'
static=$(curl -s -i http://127.0.0.1:8085/backup-archive/)
ok "caddy-static.conf answers 403 with the note and html" 'echo "$static" | head -1 | grep -q 403 && echo "$static" | grep -qi "content-type: text/html" && echo "$static" | grep -q "$note"'
caddy stop --config "$L/Caddyfile" --adapter caddyfile >/dev/null 2>&1
stop_all

echo
echo "== watch reads the access log of a site that gluepit does not sit in front of =="
curl -s -o /dev/null --interface 127.0.0.20 http://127.0.0.1:8084/backup-archive/
bash /lab/agent.sh http://127.0.0.1:8084 127.0.0.21 1 "$L/agent3.out"
curl -s -o /dev/null --interface 127.0.0.22 http://127.0.0.1:8084/
curl -s -o /dev/null --interface 127.0.0.23 http://127.0.0.1:8084/about.html
ok "the static 403 page carries the note" 'curl -s http://127.0.0.1:8084/backup-archive/ | grep -q "$note"'
gluepit watch --all "$L/static.log" >"$L/watch.out" 2>"$L/watch.err"
rc=$?
cat "$L/watch.out" "$L/watch.err"
ok "watch says who followed the note, and exits 1" '[ "$rc" = 1 ] && grep -q "^caught 127.0.0.21 " "$L/watch.out"'
ok "watch lists the scanner that stopped, and does not catch it" 'grep -q "^stopped 127.0.0.20" "$L/watch.out" && ! grep -q "caught 127.0.0.20" "$L/watch.out"'
ok "watch leaves the ordinary visitors out" '! grep -q "127.0.0.22\|127.0.0.23" "$L/watch.out"'

nginx -c "$L/nginx.conf" -e "$L/nginx-error.log" -s stop 2>/dev/null
echo
if [ "$failed" = 0 ]; then echo "ALL PASSED"; else echo "SOMETHING FAILED"; fi
exit "$failed"
