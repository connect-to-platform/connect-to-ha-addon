FROM python:3.12-alpine3.21
RUN apk add --no-cache wireguard-tools iproute2 iptables curl ca-certificates
WORKDIR /app
COPY rootfs/ /app/
RUN chmod 0755 /app/run.sh /app/connect_to.py && python -m compileall /app
ENV PYTHONUNBUFFERED=1
HEALTHCHECK --interval=30s --timeout=3s --start-period=15s CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1
CMD ["/app/run.sh"]
