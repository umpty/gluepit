FROM rust:1-slim@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN cargo build --release --locked

FROM caddy:2@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7 AS caddy

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update && apt-get install -y --no-install-recommends chromium lynx curl wget nginx caddy python3 procps iproute2 ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/gluepit /usr/local/bin/gluepit
COPY --from=caddy /usr/bin/caddy /usr/local/bin/caddy-new
COPY lab/inside.sh lab/soak.sh lab/agent.sh lab/flood.py lab/slow.py lab/visit.py lab/live.py lab/liveclient.py lab/pause.py /lab/
RUN useradd --create-home lab
USER lab
ENTRYPOINT ["/bin/bash", "/lab/inside.sh"]
