# Contributing

This project follows the [umpty handbook](https://github.com/umpty/handbook). Read `process.md` there before the first change.

```sh
make check
```

runs the lint, tests and audit of CI. `make fmt` formats. A change is ready when `make check` passes.

## Requirements

- Rust through [rustup](https://rustup.rs); the toolchain is pinned in `rust-toolchain.toml`
- make
- `make setup` installs the remaining tools

## The lab

`lab/run.sh` builds a container with Chromium, wget, curl, nginx and Caddy, and runs the visitors, the limits, the measurements and a flood against gluepit on 127.0.0.1 inside it. It touches nothing outside the container and takes about ten minutes. `lab/soak.sh` holds the trap busy for a long time and prints the memory of gluepit every 30 seconds:

```sh
docker run --rm --cpus 3 --memory 2g --entrypoint /bin/bash umpty-gluepit-lab /lab/soak.sh 900
```

Run both before a change to the trap, the limits or the proxy.
