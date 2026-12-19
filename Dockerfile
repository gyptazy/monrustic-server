# Container image of the Monrustic server.
#
#   docker build -t monrustic-server .
#
# The server reads its configuration from /etc/monrustic/monrustic.yaml and
# stores its SQLite database in /var/lib/monrustic-server (mount a volume there).
#
# Web interface:  http://<host>:8080
# Agent listener: <host>:7071
#
# ICMP checks (ping) use a file capability on the binary (cap_net_raw+ep) so
# the server does not need to run as root. If your container runtime strips
# file capabilities, add --cap-add NET_RAW to the docker run command instead.

FROM rust:1-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY web ./web
COPY plugins ./plugins
RUN cargo build --release --locked

FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libcap2-bin \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 999 monrustic \
    && useradd --system --uid 999 --gid monrustic \
       --home-dir /var/lib/monrustic-server --no-create-home \
       --shell /usr/sbin/nologin monrustic \
    && install -d -m 0750 -o monrustic -g monrustic /var/lib/monrustic-server \
    && install -d -m 0750 -g monrustic /etc/monrustic \
    && install -d -m 0755 /etc/monrustic/plugins
COPY --from=build /src/target/release/monrustic-server /usr/bin/monrustic-server
COPY packaging/monrustic.yaml /etc/monrustic/monrustic.yaml
COPY plugins/tcp_port.yaml plugins/check_tcp.sh /etc/monrustic/plugins/
RUN setcap cap_net_raw+ep /usr/bin/monrustic-server \
    && apt-get purge -y libcap2-bin && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/* \
    && chgrp monrustic /etc/monrustic/monrustic.yaml \
    && chmod 0640 /etc/monrustic/monrustic.yaml \
    && chmod 0644 /etc/monrustic/plugins/tcp_port.yaml \
    && chmod 0755 /etc/monrustic/plugins/check_tcp.sh

VOLUME /var/lib/monrustic-server
EXPOSE 8080 7071

USER monrustic
ENTRYPOINT ["/usr/bin/monrustic-server"]
CMD ["--config", "/etc/monrustic/monrustic.yaml"]
