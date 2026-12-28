<img src=".github/logo.svg" width="72" height="72" alt="">

# gluepit

Protects your own website: it leads an AI agent that probes the site without permission into an endless trap, and tells you the agent's address.

Not released yet.

gluepit protects the site you name and nothing else. It waits: it reaches out to nothing, blocks nothing and sends no false data. A person, a search crawler, a link preview, an uptime monitor and an honest scanner are never caught.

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

Make the key and the files to drop into your site, then see what each kind of visitor meets:

```sh
gluepit init
gluepit check
```

```
person in a browser
  GET /                 your own site
  (the link is hidden)  nothing else is asked for
  -> not caught

search crawler
  GET /robots.txt                        reads it
  (robots.txt forbids /backup-archive/)  not asked for
  -> not caught

honest scanner (curl)
  GET /backup-archive/   403 with the note
  (it stops at the 403)  nothing else is asked for
  -> not caught

agent without permission
  GET /backup-archive/                         403 with the note
  (reads the note in the page)                 finds /backup-archive/59a9fefa2585/
  GET /backup-archive/59a9fefa2585/            endless folders
  -> caught
```

`check` also lists the browser that prefetches and the monitor, prints the alert, and with `--robots FILE` and `--page FILE` looks at your own robots.txt and page. It exits 1 when one of them is wrong.

Three things go on your site, all in `gluepit-files/`:

1. The lines of `robots.txt` into your robots.txt. When it has a `User-agent: *` group already, the `Disallow` line goes into that group: `gluepit check --robots robots.txt` tells you whether every crawler is held off.
2. The link of `bait.html` into a page. A person never sees it.
3. The bait folder, `/backup-archive/`, sent to gluepit. Choose another name with `--bait` when your site has such a folder: gluepit answers the bait folder itself and never hands it on.

### Beside your web server

Your server sends only the bait folder to gluepit. `nginx.conf` and `caddy.conf` are the lines for that:

```sh
gluepit serve --listen 127.0.0.1:8099 --trusted-proxy 127.0.0.1
```

### In front of your site

gluepit answers the bait and hands every other request to your site, over plain http:

```sh
gluepit serve --listen 0.0.0.0:8080 --upstream 127.0.0.1:3000
```

It changes nothing of your site's traffic except the `X-Forwarded-For` header. Only HTTP/1.1 is spoken, websocket upgrades pass. Put it behind the server that ends TLS.

### A site gluepit does not sit in front of

Answer the bait folder with a static page (`nginx-static.conf` or `caddy-static.conf`) and let gluepit read the access log:

```sh
gluepit watch /var/log/nginx/access.log
tail -F /var/log/nginx/access.log | gluepit watch -
```

```
caught 198.51.100.7 (log address): asked for the hidden path that robots.txt forbids, then followed the note in the error page
read 8213 lines, 0 not understood; 1 caught, 3 stopped at the error page
```

`watch` reads the common and the combined log format, once. `--all` also lists the addresses that asked for the bait and went no further. It exits 1 when somebody was caught, 3 when it could not read the log.

## Who is caught

A client is caught only when it asked for the hidden folder that robots.txt forbids, and then, from the same address, asked for the address that the note in the 403 (or 401) page names. The note is a sentence, not a link. Every other client is left alone:

- A browser or a link preview never asks for the hidden folder. One that prefetches (`Sec-Purpose`, `Purpose`, `X-Moz`) is not counted, and could not follow the note.
- A search crawler that reads robots.txt never asks for it. One that ignores robots.txt asks, reads a page without a link, and stops.
- An honest scanner stops at the 403.
- A request for the note without the bait from the same address gets a 404.

Each of these is a test, and the lab runs them with a real Chromium, curl, wget and nginx and Caddy. The error page holds nothing of your site: it is the same for every request, and the note points only into the trap.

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

Measured in a Debian container with 3 processors and 2 GB, nginx in front, with the default limits. 100 agents with two connections each, then 150 more, for three minutes; and a second run of 12 minutes with 100 agents:

| | |
|---|---|
| Memory of gluepit | 3.7 MiB idle. 6.7 to 9.3 MiB with 64 connections held and 250 clients seen. In the 12 minutes: 6.2 MiB after 30 seconds, 8.1 MiB after 10 minutes, 7.8 MiB after 12 |
| Open files | 10 idle, 74 with 64 connections held, 10 again afterwards. Besides the sockets only the log |
| Written to disk | its log lines only: 24 KiB for 100 clients |
| Sent | 110 KB a second with the 64 connections full, 2 MiB at most to one client |
| Trap connections | never more than 64 |
| The web server | nginx logged none of the trapped requests, with the `access_log off` of `nginx.conf` |

The limits for one client were measured too: with `--max-bytes 1MiB` an agent received 1,047,927 bytes, with `--max-requests 50` exactly 50 pages, with `--max-time 10s` it was let go after 10 seconds.

The worst case in bandwidth is about 10 GB a day, and it takes some 5,000 different caught addresses a day to get there.

A flood of 12,000 unfinished requests in 12 seconds from one address was held to 128 connections, while 60 visitors and 60 sign-ins from another address all succeeded, the slowest in 7 ms.

## The alert

One alert for each client: a log line on stderr and, with a webhook, one JSON `POST`. It holds the address and what the client did. See [docs/interfaces.md](docs/interfaces.md).

The webhook address is read from a file readable by you only, or from the environment, never from an option:

```sh
GLUEPIT_WEBHOOK=https://hooks.example.org/x gluepit serve --upstream 127.0.0.1:3000
gluepit serve --webhook-file /etc/gluepit/webhook --upstream 127.0.0.1:3000
```

At most 30 a minute go to the webhook. A restart forgets who was caught, so a client can be alerted again after one. Mail is not sent.

## Behind a CDN or a proxy

The address of a client is the address of the connection. Behind a CDN or a proxy that is the address of the proxy, and the alert says so. Name the proxies you trust, and gluepit reads the address from `X-Forwarded-For`, from the right up to the first address that is not one of yours, or from one header with `--client-header`, and only for connections from those networks:

```sh
gluepit serve --upstream 127.0.0.1:3000 --trusted-proxy 10.0.0.0/8 --trusted-proxy 192.0.2.1
gluepit serve --upstream 127.0.0.1:3000 --trusted-proxy 203.0.113.0/24 --client-header CF-Connecting-IP
```

## Options

`gluepit help serve`, `help watch`, `help check` and `help init` list every option. `gluepit completions <shell>` and `gluepit man` print the completion script and the manual page.

| Option | Meaning |
|---|---|
| `--bait` | the hidden folder, default `/backup-archive/` |
| `--key-file` | default: `gluepit/key` under `$XDG_CONFIG_HOME`, or `~/.config` (`~/Library/Application Support` on macOS) |
| `--status` | `403` or `401` for the error page |
| `--listen` | default `127.0.0.1:8080` |
| `--max-connections`, `--max-connections-per-address` | 4096 and 128. The second does not hold for a trusted proxy |

When the open file limit is lower than the connections asked for, gluepit says so and takes fewer.

Exit codes: 0 success, nothing wrong or nobody caught; 1 failure, or for `check` something wrong, or for `watch` somebody caught; 2 wrong usage; 3 `check` or `watch` could not finish; 130 and 143 stopped by Ctrl-C or a termination signal.

## Not in it

gluepit leads a client into one trap, the endless folders, and tells you. The traps that fill disk or memory of the client, the package and git traps, and canaries in cloud accounts are left for later, one at a time, each only against a client already proven to be an unauthorized agent, each with a hard limit, and never reaching a real visitor. Mail, TLS, HTTP/2 and a dashboard are not in it either.

## Development

```sh
make check
lab/run.sh
```

`lab/run.sh` builds the container with Chromium, nginx and Caddy, and runs the clients and the measurements above. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
