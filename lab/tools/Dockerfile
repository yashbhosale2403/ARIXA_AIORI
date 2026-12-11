# Client tools for the attacker and the normal-traffic containers.
FROM debian:bookworm-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-client sshpass curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY tools/attack.sh tools/normal.sh /lab/
RUN chmod +x /lab/*.sh
CMD ["sleep", "infinity"]
