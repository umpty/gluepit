# Interfaces

Everything here is public interface: fields are added, never renamed or removed within a major version.

## The alert

One alert per client address. It holds the address and what the client did, and nothing of the site. It is a log line on stderr and, when a webhook is set, one JSON `POST` with `content-type: application/json`:

| Field | Meaning |
|---|---|
| `event` | `gluepit.caught` |
| `time` | UTC, RFC 3339 |
| `address` | the client address |
| `address_source` | `connection` (the address of the connection), `forwarded-for` (from a header of a trusted proxy) or `log` (from an access log, `watch`) |
| `did` | what the client did, as two sentences: asked for the hidden path that robots.txt forbids, followed the note in the error page |
| `caveat` | `a person can do this too: look before you block` |
| `warning` | `null`, or a sentence saying the address may not be the visitor's: a proxy or a CDN, or a server in front that does not set it |
| `text` | one line for chat tools that show a `text` field |

The log line is `gluepit: caught ADDRESS (SOURCE address): ...`. When the webhook is full or past 30 a minute the same line says `not sent to the webhook` and why. Every output goes through one place that writes control and invisible characters out.

An IPv6 client is one client per /64 network. The alert names the address that was seen.

## Other log lines

- `gluepit: ADDRESS asked for the bait and was shown the error page` with `--verbose`, once per address.
- `gluepit: trap closed for ADDRESS: request|byte|time limit reached after N requests, N bytes, N seconds`, once per client.
- `gluepit: the webhook answered with status N` and `the webhook could not be reached`. The address of the webhook is never printed.

## `gluepit check --json`

One object. `simulation` is always `true`: check does not look at a server. `bait`, `note` (the note of the static files and of `watch`, the same for every visitor), `visitors` (a list of `name`, `steps` with `request` and `answer`, `caught`, `as_expected`; `caught` is read from the alert that the simulation caused, not set in advance), `alert` (the line that the client would cause, or `null`), `robots_forbids_bait` (`true`, `false`, or `null` when no file was given), `crawlers_let_in` (the names in your robots.txt and the common ones that may enter), `link` (`hidden`, `visible`, `missing`, or `null`), `page_has_hidden_link` and `limits`.

## `gluepit watch --json`

One object per line. The caught ones are alerts as above. With `--all` the others are `{"event": "gluepit.stopped", "address": ...}`: an address that asked for the bait and went no further. An IPv6 address of this kind ends in `/64`.

## Files

`gluepit init` writes the key (`gluepit/key` in the configuration directory, readable by the owner only, 64 hexadecimal characters) and these files into one directory:

| File | For |
|---|---|
| `robots.txt` | the lines to add to your robots.txt |
| `bait.html` | the hidden link to add to a page of your site |
| `error.html` | the error page with the note, for a server that sends it itself |
| `nginx.conf`, `caddy.conf` | send the bait folder to `gluepit serve` on 127.0.0.1:8099, and clear the headers that a visitor could use to choose its address. They go inside the `server` block or the site block |
| `nginx-front.conf`, `caddy-front.conf` | for gluepit in front of a site: send everything to `gluepit serve --upstream` on 127.0.0.1:8080, write the address of the visitor in `X-Forwarded-For`, send the mark that tells gluepit the server does so, and clear the other client address headers |
| `nginx-static.conf`, `caddy-static.conf` | answer the bait folder with the error page, for `gluepit watch` |
