# One image for the three lab servers (web01, bastion, db01); the role is chosen at run time.
FROM debian:bookworm-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server openssh-client sshpass sudo nginx-light python3 tzdata procps ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && useradd -m -s /bin/bash deploy && echo 'deploy:Summer2026' | chpasswd \
 && useradd -m -s /bin/bash admin  && echo 'admin:Adm1n-Lab-Only!' | chpasswd \
 && echo 'deploy ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/deploy \
 && echo 'admin ALL=(ALL) NOPASSWD:/usr/bin/uptime,/usr/bin/df' > /etc/sudoers.d/admin \
 && chmod 440 /etc/sudoers.d/* \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/; s/^#\?MaxStartups.*/MaxStartups 100:30:200/' /etc/ssh/sshd_config \
 && echo 'UseDNS no' >> /etc/ssh/sshd_config
COPY server/nginx.conf /etc/nginx/sites-available/default
COPY server/mysqldump /usr/local/bin/mysqldump
COPY server/syslogd.py server/entrypoint.sh /lab/
COPY agent/arixa_agent.py /lab/
RUN chmod +x /usr/local/bin/mysqldump /lab/entrypoint.sh
EXPOSE 22 80
ENTRYPOINT ["/lab/entrypoint.sh"]
