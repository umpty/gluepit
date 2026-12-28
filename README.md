<img src=".github/logo.svg" width="72" height="72" alt="">

# gluepit

Leads an AI agent that probes your own website without permission into an endless trap and tells you its address.

Not released yet.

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

```sh
gluepit
```

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
