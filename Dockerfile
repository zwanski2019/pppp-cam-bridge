FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        ffmpeg \
        iproute2 \
        iw \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY pppp_cam_bridge ./pppp_cam_bridge

RUN pip install --no-cache-dir .

VOLUME ["/data/media"]
EXPOSE 4000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:4000/healthz', timeout=3)" || exit 1

# Host networking is required so UDP 32108 discovery reaches LAN cameras
ENTRYPOINT ["pppp-cam-bridge"]
CMD ["serve", "--host", "0.0.0.0", "--port", "4000", "--media-dir", "/data/media"]
