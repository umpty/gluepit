# Brief

| Field | Value |
|---|---|
| Size | tool |
| Blueprint | [security-tool.md](https://github.com/umpty/handbook/blob/main/blueprints/security-tool.md) and [cli.md](https://github.com/umpty/handbook/blob/main/blueprints/cli.md) |
| Stack | rust |
| Owner | ssl |

## Problem

Agents that probe a website for weak points without the owner's permission read robots.txt as a list of interesting places, follow the notes that error pages hold, and keep going. The owner learns of it, if at all, from a log read weeks later. What exists is a hosted service that also offers one of its traps as a download, and trap generators that hold crawlers and list their addresses, but that do not say who broke a rule and send no alert. The danger of a trap is on the owner's own side: a trap that serves too much costs the owner more than the agent, and one that is too eager catches a person, a crawler or a monitor.

## Users

Owners of a website or a small server, at home in a terminal and a web server configuration (nginx, Caddy), who want to know when a client goes where it was told not to, without handing their traffic or their alerts to a service.

## Prior art

Read from the pages of the programs themselves. Only iocaine was built and run, and not configured further.

| Tool | Used or read | Gets right | Gets wrong | We take |
|---|---|---|---|---|
| tarpits.ai (Eye Security) | Read, its site. Not run | The idea: a hidden link that robots.txt forbids, a 403 or 401 whose error page leaks an address that an agent follows, many kinds of trap, alerts with the address, nothing blocked. The page offers "Download to self-host" for the endless folders next to a trap address that it hosts | The other trap kinds and the alerts and the dashboard belong to their service as far as the page shows | The bait, the note in the error page, the alert and no blocking, as an open tool on your own server |
| iocaine 3.6.0 | Built from crates.io and run in a container. With its default configuration it answered 421 to every request, and warned that no list of robots and no database of unwanted networks was set. I did not configure it further, so I claim nothing else about it | Starts from one binary and a configuration file | Nothing that I ran | Nothing |
| Nepenthes | Read, its page. Not run | Endless linked pages with delays. Meant to sit behind nginx or Apache. `/stats/addresses` lists client addresses with their request counts, kept for an hour by default | The page says nothing of an alert, and says there is no way to tell search crawlers from the crawlers of AI training. It does not say who broke a rule | The endless pages, made from a key and the path and never stored; the place behind the web server |
| Cloudflare AI Labyrinth | Read, its blog. A hosted feature, not run | Managed, large. The pages it serves hold real facts that have nothing to do with your site | Closed, and on their network | Nothing |
| Spigot | Not looked up | | | |

## What makes this one worth using

1. It catches a client by what it did, never by what it says it is: first the hidden folder that robots.txt forbids, then, from the same address, the address that the error page names for that address, as a sentence and not a link. A request that another site can have started (`Sec-Fetch-Site: cross-site` or `same-site`, a prefetch header) is not a step. A browser, a prefetching browser, a link preview, a monitor, a crawler that reads robots.txt and a scanner that stops at the 403 are not caught, and each has a test. What cannot be excluded is said plainly: a person who follows the note by hand looks the same, and an address can be shared.
2. The alert comes to you, once for each client: a log line and a webhook, with the address and what it did. Nothing leaves to a service.
3. The trap costs the owner almost nothing, and that is measured: bounded in time, bytes, requests and connections for each client and for all clients, nothing stored, nothing written.
4. It fits a site the way the site is: beside the web server with files to drop in, in front of it as a proxy, or reading the access log of a site it does not touch. `gluepit check` shows what each kind of visitor meets before anything is live.

## Stack

Rust ([stack.md](https://github.com/umpty/handbook/blob/main/stack.md), step 3): one binary for people without a toolchain, small and steady memory for a program that sits on the road of every request and holds many slow connections. `tokio` and `hyper` because the program is network I/O first, and the proxy has to be correct about HTTP. Go was ruled out as equal and not preferred by the handbook for a tool that ships one binary; Python for the speed of a proxy.

## Scope

- `gluepit init` makes the key and the files to drop in (robots.txt lines, the hidden link, the error page, nginx and Caddy snippets).
- `gluepit serve` answers the bait and the trap, beside a web server or in front of a site.
- `gluepit watch` reads an access log and tells who took the bait and followed the note.
- `gluepit check` simulates what a person, a crawler, a scanner, a prefetching browser, a monitor and a client that follows the note each meet, and checks a robots.txt (every crawler it names) and a page (the link, outside comments, with the hidden attribute). It does not look at a server.
- The trap: endless folders.

## Non goals

- Attacking, probing or reaching out to anything. The only outgoing connection is the webhook that the owner names.
- Blocking, rate limiting a visitor, or serving false pages of the site. A caught client sees invented folders and nothing else; the owner blocks in the firewall.
- Later, one at a time, each only against a client that took the bait and followed the note, each with a hard limit, never reaching a real visitor, each needing its own careful scope: the trap that fills disk, the one that fills memory, the package traps, the git trap, canaries for cloud accounts.
- Later: mail, a dashboard, `check` against a live address, state that survives a restart, TLS, HTTP/2, log formats other than the common and the combined.

## Updates

The umpty installer or Homebrew, as in the README. Nothing is stored between runs except the key made by `init`, and that keeps its meaning: the same key and bait name give the same note. Changing the bait name changes the files, and `init` refuses to overwrite files it did not make unless `--force`.

## Budgets

Measured in a Debian container with 3 processors and 2 GB on an Apple M-series Mac, by `lab/run.sh` and `lab/soak.sh`, with a machine that was also used for other work.

| Budget | Target | Measured |
|---|---|---|
| Memory with 64 trap connections held | under 20 MiB | 9.3 MiB at most in the lab, 8.1 MiB after 10 minutes in the soak |
| Trap connections in all | at most 64 | 64 at most, counted at every sample of the run |
| Bytes to one client | at most 2 MiB, 1 MiB when set so | 1,047,927 bytes against a limit of 1 MiB |
| Requests to one client | exactly the limit | 50 of 50 |
| Time for one client | the limit and one page | 10 s against 10 s |
| Written to disk | log lines only | 0 B in the 165 s run, 24 KiB for 100 alerts in the soak |
| Visitors during 1,000 unfinished requests a second from one address | all served | 120 of 120 served, slowest 7 ms |
| Start | under 50 ms | `--version`, 200 runs on a busy Mac: median 8 ms, 99th percentile 37 ms |

## Entry points

| Input | Defended against |
|---|---|
| Requests on the listener | hyper parses them. A header must be complete within 10 s, also on an idle connection. A request body must keep a pace of 512 bytes a second over 30 seconds, and the time for the answer of the site starts when the body is complete. At most 4096 connections, fewer when the open file limit is low (gluepit raises its own soft limit to the hard one first, and counts two files for a visitor in front of a site). 128 for one address, and one address cannot take the last quarter of the places; neither holds for a trusted proxy, nor for a private or local peer when no proxy is named, because that peer is every visitor. A connection that became a websocket keeps its place. A path is normalized (percent decoding, dot segments, repeated slashes) before it is compared, and one over 2048 bytes is never handed on when it is in the bait. The trap gets nothing from the request: its pages depend on the key and the path |
| `X-Forwarded-For` and `--client-header` | Believed only from a connection of a trusted network. The `Connection` header is cleaned before the address is added, so a client cannot take its address off. A request with `Sec-Fetch-Site: cross-site` or `same-site`, or a prefetch header, is not a step. Read from the right up to the first address that is not trusted. Anything that is not an address makes gluepit fall back to the address of the connection and say it may be a proxy's |
| Answers of the site (proxy mode) | Passed on as streams, hop by hop headers removed, 502 and 504 for a site that is down or slow. Nothing is evaluated |
| Access log lines (`watch`) | Lines over 16 KiB are skipped and counted, invalid UTF-8 is replaced, at most 50,000 addresses are remembered, the file is read as a stream |
| Files named by `--robots`, `--page`, `--webhook-file` | At most 4 MiB, 4 KiB for the webhook. The webhook file must be readable by its owner only |
| The key file | Must be readable by its owner only, exactly 64 hexadecimal characters |
| The webhook address | Named by the owner, so it may be inside the network on purpose. One POST per client, no redirect followed, a timeout of 10 s, at most 30 a minute, a queue of 64. Never printed |
| Arguments | Parsed into types before anything starts. The bait is one plain folder name. Sizes and times are bounded |
| Output | One place writes control characters and invisible characters out. An alert holds an address that was parsed, and fixed sentences |

Assets: the bandwidth, memory, connections and files of the owner's server, and the page the visitors see. Trust boundary: the connection address against the headers of a proxy. Out of scope: a client that is spread over many addresses and each of them stays inside the limit, which costs at most 2 MiB for each; a distributed flood of unfinished requests, which belongs to the CDN in front.

## Deviations

- The blueprint for a scanner asks for a scope guard, a scheduler, findings and a report. gluepit starts nothing, so its scope is the owner's own site by construction: the only target is the listener, and the only outgoing connection is the webhook. Its "finding" is the alert.
- It does not identify itself on requests, because it makes none. The webhook request carries the user agent `gluepit`.
- `watch` and `check` exit 1 for a finding and 3 when they could not finish, as the interface page says for checks. `watch` exits 1 when it caught somebody, because a script that runs it from cron wants that.
- No Windows test: the code compiles for it, but nothing was run there.

## Done

- Every visitor of `check` meets what the README shows, and only the agent is caught. Passing: `tests/cli/visitors.rs`.
- A real browser engine with prefetch rules, curl, a crawler that reads robots.txt, one that ignores it, and a client that follows the bait and the note, against real nginx and Caddy: `lab/run.sh`.
- The cost to the owner is measured: memory, open files, disk, bandwidth, connections.
- The hostile cases: a flood of unfinished requests next to a sign-in, the note without the bait, strangers that flood the table, forged forwarded headers, odd spellings of the bait path, very long paths.
- Every option, error and exit code is tried and documented.
