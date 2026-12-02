FROM kalilinux/kali-rolling

RUN apt-get update && apt-get install -y --no-install-recommends \
        sqlmap nikto ffuf python3 python3-pip python3-requests \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

WORKDIR /attacks
# Baked in at build time (not bind-mounted): avoids flaky reads on long scripts
# over Docker Desktop's Windows file sharing. Only data/ is bind-mounted (see compose).
COPY attacks/ /attacks/
RUN chmod +x /attacks/*.sh
CMD ["sleep", "infinity"]
