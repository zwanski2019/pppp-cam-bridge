FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        ffmpeg \
        iproute2 \
        iw \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY pppp_cam_bridge ./pppp_cam_bridge

RUN pip install --no-cache-dir --no-build-isolation .

VOLUME ["/data/media"]
EXPOSE 4000

# Host networking is required so UDP 32108 discovery reaches LAN cameras
ENTRYPOINT ["pppp-cam-bridge"]
CMD ["serve", "--host", "0.0.0.0", "--port", "4000", "--media-dir", "/data/media"]
