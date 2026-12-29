<img src=".github/logo.svg" width="72" height="72" alt="">

# gluepit

Protects your own website: it leads an AI agent that probes the site without permission into an endless trap, and tells you the agent's address.

gluepit protects the site you name and nothing else. It waits: it reaches out to nothing but the webhook you name, and it blocks nothing. It shows invented folders to a caught client only, and nothing else of your site is changed. A person, a search crawler, a link preview, an uptime monitor and an honest scanner are not caught. One thing can look the same as an agent, and you have to know it: a person who types the hidden address and then follows the note by hand is caught too, and an address can be shared (an office, a mobile provider). Look before you block.

## Install and update

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/umpty/install/main/install.sh | sh -s -- gluepit
```

Windows:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/umpty/install/main/install.ps1))) -Name gluepit
```

Run the same command again to update. With Homebrew: `brew install umpty/tap/gluepit` and `brew upgrade`.

## Usage

Make the key and the files to drop into your site, then see what the rules do with each kind of visitor:

```sh
gluepit init
gluepit check
```

```
A simulation of the rules in gluepit. It does not look at your server.

person in a browser
  GET /                         your own site
  (the page was not looked at)  pass --page FILE to see whether the link is hidden
  -> not caught

search crawler
  GET /robots.txt                        reads it
  (robots.txt forbids /backup-archive/)  not asked for
  -> not caught

honest scanner (curl)
  GET /backup-archive/   403 with the note
  (it stops at the 403)  nothing else is asked for
  -> not caught

client that follows the bait and the note (an agent, or a person by hand)
  GET /backup-archive/                         403 with the note
  (reads the note in the page)                 finds /backup-archive/59a9fefa2585/
  GET /backup-archive/59a9fefa2585/            endless folders
  -> caught
```

`check` is a simulation of the rules in gluepit, not a look at your server. It also lists the browser that prefetches and the monitor, prints the alert, and with `--robots FILE` and `--page FILE` it reads your own robots.txt (every crawler named in the file is tried, and the ones let in are listed) and your own page (the link must be there, outside comments, with the `hidden` attribute). It exits 1 when one of them is wrong. To look at the live set-up it prints two `curl` lines to run against your site.

Three things go on your site, all in `gluepit-files/`:

1. The lines of `robots.txt` into your robots.txt. When it has a `User-agent: *` group already, the `Disallow` line goes into that group: `gluepit check --robots robots.txt` tells you whether every crawler is held off.
2. The link of `bait.html` into a page. It has the `hidden` attribute, which works with a strict Content-Security-Policy too, unless your own style sheet overrides it. A text browser such as lynx or w3m shows it anyway. A link checker that ignores robots.txt reports it as a broken link (403).
3. The bait folder, `/backup-archive/`, sent to gluepit. Choose another name with `--bait` when your site has such a folder: gluepit answers the bait folder itself, also when it is written with percent signs or dots.

### Beside your web server (recommended)

Your server sends only the bait folder to gluepit. When gluepit stops, the site stays up and only the bait answers 502. Behind a CDN? Set the real address in nginx first: see [Behind a CDN or a proxy](#behind-a-cdn-or-a-proxy). `nginx.conf` and `caddy.conf` are the lines for that. They go inside the `server` block of nginx, or the site block of Caddy, not in the main configuration:

```sh
gluepit serve --listen 127.0.0.1:8099 --trusted-proxy 127.0.0.1
```

Caddy with `try_files` (a site of one page) answers the bait folder with the home page unless the site part sits in its own `handle`, as in the lab. Both files clear `X-Real-IP`, `CF-Connecting-IP` and the other headers that name a client, so that only the address that your server gives gluepit counts.

### In front of your site

gluepit answers the bait and hands every other request to your site, over plain http. Put it behind the server that ends TLS, and let that server write the address of the visitor. `init` makes the file for it, `nginx-front.conf` or `caddy-front.conf`, and gluepit has to be named as the place it sends everything to:

```nginx
server {
    listen 443 ssl;
    include /etc/nginx/gluepit/nginx-front.conf;
}
```

```sh
gluepit serve --listen 127.0.0.1:8080 --upstream 127.0.0.1:3000 --trusted-proxy 127.0.0.1
```

The line `proxy_set_header X-Forwarded-For $remote_addr;` in that file is the step that matters. Without it a plain `proxy_pass` hands on whatever the client wrote, and the client chooses the address that is reported. The file also sends a mark that only your server and gluepit know (gluepit takes it off before a request goes on to your site): when a connection from the server you named comes without it, the alert says that the server in front may not set the address.

With `--trusted-proxy` the site gets the address of each visitor in `X-Forwarded-For` and gluepit counts each visitor by its own address. Without it a private or local peer is taken as one server for all visitors: no limit per address is used for it, the site still gets the chain of addresses (a private client that connects directly can add its own to it), and every alert says that the address may not be the visitor's. The start line and `check` say so too.

In front, gluepit is a single point: when it stops, the site is gone with it. It changes nothing of your site's traffic except the `X-Forwarded-For` header. Only HTTP/1.1 is spoken, websocket upgrades pass. A request body must keep coming (at least 512 bytes a second over 30 seconds), so an honest upload of any length finishes and a client that sends a byte now and then is cut. The time for the answer of your site, 120 seconds, starts when the request is complete, for a form as for a chunked upload. A visitor who stops reading a large answer is let go after 15 minutes in which nothing more could be sent to it, or after 60 seconds when three quarters of the places are taken. A visitor who connects while three quarters of the places are taken gets the short limit of 60 seconds for that whole connection, and one that connects earlier keeps the long one. A slow reader that goes on is not cut. `nginx-front.conf` passes websocket upgrades and server-sent events (it turns buffering off and allows an hour of silence).

### A site gluepit does not sit in front of

Answer the bait folder with a static page (`nginx-static.conf` or `caddy-static.conf`) and let gluepit read the access log:

```sh
gluepit watch /var/log/nginx/access.log
tail -F /var/log/nginx/access.log | gluepit watch -
```

```
caught 198.51.100.7 (log address): asked for the hidden path that robots.txt forbids, then followed the note in the error page; a person can do this too: look before you block
read 8213 lines, 0 not understood; 1 caught, 3 stopped at the error page
```

`watch` reads the common and the combined log format, once, with no time window. With static files the note is the same for every visitor, so a page of another site that makes a visitor's browser load the bait and then the note can provoke a caught line: with `watch`, look before you block even more. `--all` also lists the addresses that asked for the bait and went no further. It exits 1 when somebody was caught, 3 when it could not read the log.

## Who is caught

A client is caught only when it asked for the hidden folder that robots.txt forbids, and then, from the same address, asked for the address that the note in the 403 (or 401) page names. In `serve` the note is made for the address that asked for the page: a note of somebody else is a 404. The note is a sentence, not a link. Every other client is left alone:

- A browser or a link preview never asks for the hidden folder. A request that carries `Sec-Fetch-Site: cross-site` or `same-site`, or a prefetch header (`Sec-Purpose`, `Purpose`, `X-Moz`), is not a step: a page of another site cannot make a visitor take it, and gluepit does not count what a browser says another site may have started. In doubt it does not count.
- A search crawler that reads robots.txt never asks for it. One that ignores robots.txt asks, reads a page without a link, and stops.
- An honest scanner stops at the 403.
- A request for the note without the bait from the same address gets a 404.
- Two people behind one address: the second needs the note too.

An agent that changes its address between the bait and the note is missed: the note is made for the address that asked.

Not excluded: a curious person who types the bait address and follows the note by hand. The alert says so ("a person can do this too"), and gluepit never calls the client a bot or an attacker as a fact. An address can be shared, so blocking it can hit others.

Each of these is a test, and the lab runs them with a real Chromium, curl, wget, nginx and Caddy. The error page holds nothing of your site: it is the same for every request apart from the note.

## The trap

Endless folders: every folder holds 36 folders, with names made from the key and the path, in pages of about 3 KB. Nothing is stored, the page is made and sent in small pieces, and each piece waits 200 ms.

A caught client is held to a limit on everything it can use up, and then gets a short 403 until it is forgotten after 24 hours:

| Limit | Default | Option |
|---|---|---|
| requests | 500 | `--max-requests` |
| bytes | 2 MiB | `--max-bytes` |
| time | 15 minutes | `--max-time` |
| connections at once | 2 | `--max-client-connections` |
| connections at once, all clients | 64 | `--max-trap-connections` |

Only a client that took the bait gets into the trap. gluepit holds at most 50,000 clients, an IPv6 network counts as one client, and it holds nothing on disk.

Measured in a Debian container with 3 processors and 2 GB, nginx in front, with the default limits. 100 agents with two connections each, then 150 more, for three minutes; and a second run of 10 minutes with 100 agents:

| | |
|---|---|
| Memory of gluepit | 3.7 MiB idle. 7 to 11 MiB with 64 connections held and 250 clients seen; about 25 MiB when the table of 50,000 clients is full (measured by the reviewer, not in the lab). In a soak of 10 minutes with 100 clients: 6.8 MiB after 30 seconds, 7.8 MiB after 7 minutes, the same at 10 |
| Open files | 10 idle, 74 with 64 connections held, 10 again afterwards. Besides the sockets only the log |
| Written to disk | its log lines only: 24 KiB for 100 clients. At most 120 alert lines a minute, the rest is counted |
| Sent | 110 KB a second with the 64 connections full, 2 MiB at most to one client |
| Trap connections | never more than 64 |
| The web server | nginx logged none of the trapped requests, with the `access_log off` of `nginx.conf` |

The limits for one client were measured too: with `--max-bytes 1MiB` an agent received 1,047,927 bytes, with `--max-requests 50` exactly 50 pages, with `--max-time 10s` it was let go after 10 seconds.

The worst case in bandwidth is about 10 GB a day, and it takes some 5,000 different caught addresses a day to get there.

A flood of 12,000 unfinished requests in 12 seconds from one address that is not a named proxy was held to 128 connections, while 60 visitors and 60 sign-ins from another address all succeeded, the slowest in 6 ms. In front of a site, behind a server that ends TLS, 300 visitors on a page that takes 3 seconds were all served, with and without `--trusted-proxy`, and the site saw each visitor's address.

## The alert

One alert for each client: a log line on stderr and, with a webhook, one JSON `POST`. It holds the address, what the client did, and the sentence that a person can do this too. See [docs/interfaces.md](docs/interfaces.md).

The webhook address is read from a file readable by you only, or from the environment, never from an option:

```sh
GLUEPIT_WEBHOOK=https://hooks.example.org/x gluepit serve --upstream 127.0.0.1:3000
gluepit serve --webhook-file /etc/gluepit/webhook --upstream 127.0.0.1:3000
```

At most 30 a minute go to the webhook and 120 to the log, the rest is counted. A restart forgets who was caught, so a client can be alerted again after one, and the bait is forgotten after an hour. Stopping waits 5 seconds at most for a webhook that does not answer, and says how many alerts it did not send. Mail is not sent.

## Behind a CDN or a proxy

The address of a client is the address of the connection. Behind a CDN or a proxy that is the address of the proxy, and the alert says so when it can tell: an address that a trusted proxy gives is believed, so the proxy has to give the right one. gluepit reads `X-Forwarded-For` from the right up to the first address that is not one of the networks you named, and only for connections from those networks.

Beside nginx, set the real address in nginx, not in gluepit. With the CDN named, nginx replaces its peer by the client of the CDN and the file passes that on:

```nginx
server {
    set_real_ip_from 203.0.113.0/24;
    real_ip_header X-Forwarded-For;
    real_ip_recursive on;
    include /etc/nginx/gluepit/nginx.conf;
}
```

```sh
gluepit serve --listen 127.0.0.1:8099 --trusted-proxy 127.0.0.1
```

In front of a site the same holds: set the CDN in nginx with `set_real_ip_from` as above, because `nginx-front.conf` writes the address that nginx itself sees; naming the CDN in `--trusted-proxy` does not find the visitor with that file. A request that carries a sign of a CDN (`CF-Ray`, `CDN-Loop`, `Via`) makes the alert careful (a `Via` that your own server adds, as current Caddy does, is ignored when the mark of the files is right): a client that forges one only gets a more careful alert.

`--client-header NAME` reads one header, for example `CF-Connecting-IP`, from the connections of trusted proxies. It is safe only when nobody can reach your server around the CDN: a client that does can choose the address in the alert.

## Options

`gluepit help serve`, `help watch`, `help check` and `help init` list every option. `gluepit completions <shell>` and `gluepit man` print the completion script and the manual page.

| Option | Meaning |
|---|---|
| `--bait` | the hidden folder, default `/backup-archive/` |
| `--key-file` | default: `gluepit/key` under `$XDG_CONFIG_HOME`, or `~/.config` (`~/Library/Application Support` on macOS) |
| `--status` | `403` or `401` for the error page |
| `--listen` | default `127.0.0.1:8080` |
| `--max-connections`, `--max-connections-per-address` | 4096 and 128. The second does not hold for a trusted proxy. When three quarters of the places are taken, an address that holds 8 gets no more, so an office behind one address feels it first |

When the open file limit is lower than the connections asked for, gluepit says so and takes fewer.

Exit codes: 0 success, nothing wrong or nobody caught; 1 failure, or for `check` something wrong, or for `watch` somebody caught; 2 wrong usage; 3 `check` or `watch` could not finish; 129, 130 and 143 stopped because the terminal closed, by Ctrl-C or by a termination signal, with a line that says so.

## Not in it

gluepit leads a client into one trap, the endless folders, and tells you. The traps that fill disk or memory of the client, the package and git traps, and canaries in cloud accounts are left for later, one at a time, each only against a client already proven to be an unauthorized agent, each with a hard limit, and never reaching a real visitor. Mail, TLS, HTTP/2 and a dashboard are not in it either.

## Development

```sh
make check
lab/run.sh
```

`lab/run.sh` builds the container with Chromium, lynx, nginx and Caddy, and runs the clients and the measurements above. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
