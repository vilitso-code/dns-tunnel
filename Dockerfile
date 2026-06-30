FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY server/dns_server.py .

EXPOSE 53/udp 53/tcp

# Configuration is supplied via environment variables (see docker-compose.yml
# or deploy/dns-tunnel.env.example for the full list).
ENTRYPOINT ["python", "dns_server.py"]
