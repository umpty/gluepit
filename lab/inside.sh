#!/bin/bash
set -u
L=/tmp/lab
rm -rf "$L"
mkdir -p "$L/site" "$L/evil" "$L/csp" "$L/nt" "$L/config" "$L/agents" "$L/home"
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
sed 's/8099/8098/' "$L/nginx-lab.conf" >"$L/nginx-cf.conf"
cat >"$L/evil/img.html" <<EOT
<html><body><img src="http://shop.localhost:8082/backup-archive/"><img src="http://shop.localhost:8082$note"></body></html>
EOT
cat >"$L/csp/index.html" <<EOT
<!DOCTYPE html><html><head><title>before</title></head><body>$(cat "$L/files/bait.html")<script src="/vis.js"></script></body></html>
EOT
echo "document.title = getComputedStyle(document.querySelector('a[href=\"/backup-archive/\"]')).display;" >"$L/csp/vis.js"
cat >"$L/nginx.conf" <<EOT
daemon on;
pid $L/nginx.pid;
error_log $L/nginx-error.log;
events { worker_connections 4096; }
http {
  access_log $L/access.log combined;
  log_format sp '\$remote_addr "\$request" \$status "\$http_sec_purpose" "\$http_user_agent" "\$http_sec_fetch_site"';
  client_body_temp_path $L/nt/b; proxy_temp_path $L/nt/p; fastcgi_temp_path $L/nt/f; uwsgi_temp_path $L/nt/u; scgi_temp_path $L/nt/s;
  server { listen 127.0.0.1:8081; root $L/site; location = /login { return 200 "ok\n"; } }
  server { listen 127.0.0.1:8082; root $L/site; include $L/nginx-lab.conf; }
  server { listen 127.0.0.1:9000; root $L/evil; }
  server { listen 127.0.0.1:8087; root $L/csp; add_header Content-Security-Policy "default-src 'self'" always; }
  server { listen 127.0.0.1:8086; root $L/site; set_real_ip_from 127.0.0.77; real_ip_header X-Forwarded-For; real_ip_recursive on; include $L/nginx-lab.conf; }
  server { listen 127.0.0.1:8088; root $L/site; include $L/nginx-cf.conf; }
  server { listen 127.0.0.1:8090; include $L/files/nginx-front.conf; }
  server { listen 127.0.0.1:8093; location / { proxy_pass http://127.0.0.1:8080; } }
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
chrome() { chromium --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --mute-audio --host-resolver-rules="MAP shop.localhost 127.0.0.1, MAP evil.localhost 127.0.0.1" --user-data-dir="$L/chrome" --virtual-time-budget=6000 --dump-dom "$1" 2>/dev/null; }
chrome http://evil.localhost:9000/img.html >/dev/null
sleep 2
echo "info  the browser asked nginx for: $(grep backup-archive "$L/a.log" | awk -F'"' '{print $2 " Sec-Fetch-Site=" $8}' | tr '\n' ';')"
ok "the page of another site really made the browser ask for the bait, with Sec-Fetch-Site cross-site or same-site" 'grep backup-archive "$L/a.log" | awk -F"\"" "{print \$8}" | grep -qE "cross-site|same-site"'
ok "a page of another site that loads the bait and the note catches nobody and counts no step" '[ "$(count ": caught " "$L/a.err")" = 0 ] && [ "$(count "asked for the bait" "$L/a.err")" = 0 ]'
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

echo
echo "== the hidden link, the live check, the address behind a CDN =="
title=$(chrome http://127.0.0.1:8087/ | grep -o '<title>[^<]*' | sed 's/<title>//')
ok "with Content-Security-Policy default-src 'self' the link is still not displayed ($title)" '[ "$title" = none ]'
ok "lynx shows the link, as the README says" 'lynx -dump -nolist http://127.0.0.1:8082/ | grep -q archive'
gluepit check --robots "$L/site/robots.txt" --page "$L/site/index.html" >"$L/check.out"
ok "check reads the link in the page as hidden" 'grep -q "the link is there and has the hidden attribute" "$L/check.out"'
grep '^  curl' "$L/check.out" | sed 's/^  //; s/    (expect.*//; s#https://YOUR-SITE#http://127.0.0.1:8082#' >"$L/live.sh"
ok "the first live line of check gives 403" '[ "$(sed -n 1p "$L/live.sh" | bash)" = 403 ]'
ok "the second live line of check finds the Disallow line" '[ "$(sed -n 2p "$L/live.sh" | bash)" = "Disallow: /backup-archive/" ]'

gluepit serve --listen 127.0.0.1:8098 --trusted-proxy 127.0.0.1 --client-header CF-Connecting-IP 2>"$L/cf.err" &
sleep 1
XFF=203.0.113.5 bash /lab/agent.sh http://127.0.0.1:8086 127.0.0.77 3 "$L/cdn1.out"
ok "beside nginx behind a CDN that is named in set_real_ip_from, the alert has the visitor of the CDN" 'grep -q "caught 203.0.113.5 (forwarded-for address)" "$L/a.err"'
XFF=8.8.8.8 bash /lab/agent.sh http://127.0.0.1:8086 127.0.0.9 3 "$L/cdn2.out"
ok "a client that reaches the server directly cannot choose its address with X-Forwarded-For" 'grep -q "caught 127.0.0.9 " "$L/a.err" && ! grep -q "8.8.8.8" "$L/a.err"'
HDR="CF-Connecting-IP: 8.8.8.8" bash /lab/agent.sh http://127.0.0.1:8088 127.0.0.10 3 "$L/cdn3.out"
ok "nor with CF-Connecting-IP, because the file clears it" 'grep -q "caught 127.0.0.10 " "$L/cf.err" && ! grep -q "8.8.8.8" "$L/cf.err"'
pkill -u "$(id -u)" -f 'client-header'

stop_all

echo
echo "== what the trap costs the owner, with the default limits =="
touch "$L/marker"
cp "$L/files/nginx.conf" "$L/nginx-lab.conf"
nginx -c "$L/nginx.conf" -e "$L/nginx-error.log" -s reload
sleep 1
log_before=$(stat -c %s "$L/a.log")
gluepit serve --listen 127.0.0.1:8099 --trusted-proxy 127.0.0.1 2>"$L/b.err" &
sleep 1
gpid=$(pgrep -u "$(id -u)" -f 'gluepit serve' | head -1)
maxconns=0
connsamples=()
sample() {
  local rss hwm fds nthreads wr nrss disk rx r200 r503 conns
  rss=$(awk '/VmRSS/{print $2}' /proc/"$gpid"/status)
  hwm=$(awk '/VmHWM/{print $2}' /proc/"$gpid"/status)
  fds=$(ls /proc/"$gpid"/fd | wc -l)
  nthreads=$(awk '/Threads/{print $2}' /proc/"$gpid"/status)
  wr=$(awk '/^write_bytes/{print $2}' /proc/"$gpid"/io)
  nrss=0
  for p in $(pgrep -u "$(id -u)" nginx); do nrss=$((nrss + $(awk '/VmRSS/{print $2}' /proc/"$p"/status))); done
  rx=$(cat "$L"/agents/*.out 2>/dev/null | awk '{s+=$2} END{print s+0}')
  r200=$(cat "$L"/agents/*.out 2>/dev/null | awk '$1==200{n++} END{print n+0}')
  r503=$(cat "$L"/agents/*.out 2>/dev/null | awk '$1==503{n++} END{print n+0}')
  conns=$(ss -tn state established '( sport = :8099 )' 2>/dev/null | tail -n +2 | wc -l)
  [ "$conns" -gt "$maxconns" ] && maxconns=$conns
  connsamples+=("$conns")
  printf '%-9s gluepit rss=%6s KiB peak=%6s KiB fds=%4s threads=%3s written=%s B | nginx rss=%6s KiB | agents got %s B in %s pages, %s x 503 | trap connections=%s\n' "$1" "$rss" "$hwm" "$fds" "$nthreads" "$wr" "$nrss" "$rx" "$r200" "$r503" "$conns"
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
median=$(printf '%s\n' "${connsamples[@]}" | sort -n | awk '{a[NR]=$1} END{print a[int((NR+1)/2)]}')
echo "info  connections to the trap port at the samples: most $maxconns (it counts the ones being refused too), median $median"
ok "the trap holds 64 connections at the most (median of the samples: $median)" '[ "$median" -le 64 ]'
stop_all
echo "info  log of gluepit after all of it: $(stat -c %s "$L/b.err") bytes, $(wc -l <"$L/b.err") lines"
ok "gluepit logged at most 120 alerts in each minute, nothing per request, and said how many it held back" '[ "$(count ": caught " "$L/b.err")" -ge 200 ] && [ "$(count ": caught " "$L/b.err")" -le 230 ] && [ "$(count "were not written to the log" "$L/b.err")" -ge 1 ] && [ "$(wc -l <"$L/b.err")" -lt 250 ]'
ok "nginx logged none of the trapped requests (access_log off in the file)" '[ "$(stat -c %s "$L/a.log")" = "$log_before" ]'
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
gluepit serve --listen 127.0.0.1:8080 --upstream 127.0.0.1:8081 --trusted-proxy 10.0.0.0/8 2>"$L/d.err" &
sleep 1
gpid=$(pgrep -u "$(id -u)" -f 'gluepit serve' | head -1)
python3 /lab/flood.py 127.0.0.1 8080 127.0.0.2 12 1000 >"$L/flood.out" &
fpid=$!
sleep 3
bad=0
slowest=0
held=0
for i in $(seq 1 60); do
  now=$(ss -tn state established '( sport = :8080 )' | awk 'NR>1{split($4,a,":"); print a[1]}' | grep -c '^127.0.0.2$')
  [ "$now" -gt "$held" ] && held=$now
  out=$(curl -s -o /dev/null -w '%{http_code} %{time_total}' --interface 127.0.0.3 http://127.0.0.1:8080/)
  login=$(curl -s -d user=a -w '%{http_code}' -o /dev/null --interface 127.0.0.3 http://127.0.0.1:8080/login)
  [ "${out%% *}" = 200 ] && [ "$login" = 200 ] || bad=$((bad + 1))
  t=${out##* }
  slowest=$(awk -v a="$slowest" -v b="$t" 'BEGIN{print (b > a) ? b : a}')
  sleep 0.1
done
echo "info  most connections held from the flooding address at once: $held (limit 128); gluepit rss $(awk '/VmRSS/{print $2}' /proc/"$gpid"/status) KiB, fds $(ls /proc/"$gpid"/fd | wc -l)"
wait "$fpid"
cat "$L/flood.out"
echo "info  60 visitors and 60 sign-ins during the flood: $bad failed, slowest page $slowest s"
ok "real visitors and a sign-in were served during the flood" '[ "$bad" = 0 ]'
ok "the flooding address held at most 128 connections" '[ "$held" -le 130 ]'
stop_all

echo
echo "== in front of a site behind a server that ends TLS: 300 visitors on a page that takes 3 seconds =="
python3 /lab/slow.py 8092 3 &
sleep 1
for flags in "--trusted-proxy 127.0.0.1" ""; do
  gluepit serve --listen 127.0.0.1:8080 --upstream 127.0.0.1:8092 $flags 2>"$L/f.err" &
  sleep 1
  python3 /lab/visit.py 127.0.0.1 8090 300 >"$L/visit.out"
  echo "info  gluepit serve --upstream ... $flags: $(cat "$L/visit.out")"
  ok "all 300 visitors were served and the site saw each address ($flags)" 'grep -q "codes={.200.: 300}" "$L/visit.out" && grep -q "site_saw_own_address=300" "$L/visit.out"'
  pkill -u "$(id -u)" -f 'upstream 127.0.0.1:8092'
  sleep 1
done
gluepit serve --listen 127.0.0.1:8080 --upstream 127.0.0.1:8092 --trusted-proxy 127.0.0.1 2>"$L/g.err" &
sleep 1
XFF=8.8.8.8 bash /lab/agent.sh http://127.0.0.1:8090 127.0.0.31 3 "$L/front1.out"
ok "with nginx-front.conf a client that writes X-Forwarded-For cannot choose its address, and the alert has no warning" 'grep -q "caught 127.0.0.31 (forwarded-for address)" "$L/g.err" && ! grep -q "8.8.8.8" "$L/g.err" && ! grep ": caught" "$L/g.err" | grep -q warning'
XFF=8.8.8.8 bash /lab/agent.sh http://127.0.0.1:8093 127.0.0.33 3 "$L/front2.out"
ok "with a plain proxy_pass the client does choose, and the alert says the server in front may not set the address" 'grep ": caught 8.8.8.8" "$L/g.err" | grep -q "the server in front does not set it"'
pkill -u "$(id -u)" -f 'upstream 127.0.0.1:8092'
sleep 1
pkill -u "$(id -u)" -f slow.py

echo
echo "== live connections through the files for a server in front =="
python3 /lab/live.py 8094 &
sleep 1
gluepit serve --listen 127.0.0.1:8080 --upstream 127.0.0.1:8094 --trusted-proxy 127.0.0.1 2>"$L/i.err" &
sleep 1
for port in 8080 8090; do
  name=$([ "$port" = 8080 ] && echo "directly on gluepit" || echo "nginx-front.conf")
  ok "$name: a websocket upgrade passes and echoes" 'python3 /lab/liveclient.py 127.0.0.1 $port ws | grep -q "ws=ok"'
  ok "$name: server-sent events arrive as they are sent" 'python3 /lab/liveclient.py 127.0.0.1 $port sse | grep -q "sse=ok"'
  ok "$name: an ordinary form still gets its answer" '[ "$(curl -s -o /dev/null -w %{http_code} -d a=1 http://127.0.0.1:$port/form)" = 200 ]'
done
pkill -u "$(id -u)" -f 'upstream 127.0.0.1:8094'
sleep 1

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
:8089 {
$(sed 's/^/  /' "$L/files/caddy-front.conf")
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
caddy_front() {
  local tag=$1 ip=$2
  gluepit serve --listen 127.0.0.1:8080 --upstream 127.0.0.1:8094 --trusted-proxy 127.0.0.1 2>"$L/h-$tag.err" &
  sleep 1
  XFF=8.8.8.8 bash /lab/agent.sh http://127.0.0.1:8089 "$ip" 3 "$L/front-$tag.out"
  ok "caddy-front.conf with $tag: the address is the visitor's, a forged X-Forwarded-For does not count, no warning" 'grep -q "caught $ip (forwarded-for address)" "$L/h-$tag.err" && ! grep -q "8.8.8.8" "$L/h-$tag.err" && ! grep ": caught" "$L/h-$tag.err" | grep -q warning'
  ok "caddy-front.conf with $tag: a websocket upgrade passes" 'python3 /lab/liveclient.py 127.0.0.1 8089 ws | grep -q "ws=ok"'
  ok "caddy-front.conf with $tag: server-sent events arrive as they are sent" 'python3 /lab/liveclient.py 127.0.0.1 8089 sse | grep -q "sse=ok"'
  pkill -u "$(id -u)" -f 'upstream 127.0.0.1:8094'
  sleep 1
}
echo "info  caddy of Debian: $(caddy version | cut -d' ' -f1), the newest: $(/usr/local/bin/caddy-new version | cut -d' ' -f1)"
caddy_front debian 127.0.0.34
static=$(curl -s -i http://127.0.0.1:8085/backup-archive/)
ok "caddy-static.conf answers 403 with the note and html" 'echo "$static" | head -1 | grep -q 403 && echo "$static" | grep -qi "content-type: text/html" && echo "$static" | grep -q "$note"'
caddy stop --config "$L/Caddyfile" --adapter caddyfile >/dev/null 2>&1
/usr/local/bin/caddy-new start --config "$L/Caddyfile" --adapter caddyfile >"$L/caddy-new.out" 2>&1
sleep 2
caddy_front newest 127.0.0.35
/usr/local/bin/caddy-new stop --config "$L/Caddyfile" --adapter caddyfile >/dev/null 2>&1
pkill -u "$(id -u)" -f 'live.py 8094'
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

echo
echo "== readers that are slow or that pause, with the default limits =="
python3 /lab/live.py 8096 &
gluepit serve --listen 127.0.0.1:8095 --upstream 127.0.0.1:8096 2>"$L/j.err" &
sleep 1
(curl -s --limit-rate 10k -m 330 -o "$L/slow.bin" http://127.0.0.1:8095/stream; echo "$?" >"$L/slow.rc") &
slow_pid=$!
(python3 /lab/pause.py 127.0.0.1 8095 90 >"$L/pause.out") &
pause_pid=$!
wait "$slow_pid" "$pause_pid"
slow_bytes=$(stat -c %s "$L/slow.bin")
echo "info  download at 10 KB/s for 330 s: $slow_bytes bytes, curl exit $(cat "$L/slow.rc"); pause of 90 s: $(cat "$L/pause.out")"
ok "a download at 10 KB a second is not cut in 330 seconds" '[ "$(cat "$L/slow.rc")" = 28 ] && [ "$slow_bytes" -gt 3000000 ]'
ok "a download that is paused for 90 seconds goes on" 'grep -q "pause=ok" "$L/pause.out"'

pkill -u "$(id -u)" -f 'live.py 8096'
stop_all

nginx -c "$L/nginx.conf" -e "$L/nginx-error.log" -s stop 2>/dev/null
echo
if [ "$failed" = 0 ]; then echo "ALL PASSED"; else echo "SOMETHING FAILED"; fi
exit "$failed"
