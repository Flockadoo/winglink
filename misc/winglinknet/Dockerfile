FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      iproute2 iptables nftables iputils-ping procps ca-certificates jq \
    && rm -rf /var/lib/apt/lists/*
