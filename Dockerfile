FROM python:3.12-slim

# Non-root user for hardened runtime
RUN useradd -m -u 10001 sentinel
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY hardening.py integrity.py soc_controls.py cloud_store.py policy.json approved_baseline.json ./
COPY mcp_order_server.py mcp_sentinel_gateway.py siem_forwarder.py live_api_server.py mcp_sentinel_preview.html ./

RUN mkdir -p /data && chown -R sentinel:sentinel /app /data
USER sentinel

EXPOSE 8787
ENV PYTHONUNBUFFERED=1

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/api/health', timeout=3)" || exit 1

CMD ["python", "live_api_server.py", "--host", "0.0.0.0", "--port", "8787"]
