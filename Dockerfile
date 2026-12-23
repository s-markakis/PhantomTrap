FROM python:3.12-slim

# Honeypots are deliberately exposed to hostile traffic. Run as a non-root user
# and keep the image minimal to shrink the blast radius if a service is abused.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /opt/phantomtrap

# Install dependencies first for better layer caching.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Application code.
COPY . .

# Runtime data lives in a volume so captured sessions/malware survive restarts.
RUN mkdir -p data/malware data/signatures data/sessions data/logs \
    && useradd --system --no-create-home --uid 10001 phantom \
    && chown -R phantom:phantom /opt/phantomtrap
VOLUME ["/opt/phantomtrap/data"]

USER phantom

# Default ports: dashboard 8080. Honeypot service ports (e.g. 22/80/3306) are
# set in config/honeypot_config.json — publish them with -p at run time.
# Binding port 22 inside the container does NOT need host root; map it with
# `-p 22:22`. To reach the dashboard, set bind_address 0.0.0.0 and a new password
# in the config, and publish it on loopback only: -p 127.0.0.1:8080:8080.
EXPOSE 8080

CMD ["python3", "core/manager.py"]
