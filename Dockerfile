# AntiArtex monitor image: builds the vendored engine (antiartex-core) and the
# CLI, then tails an nginx access log and judges clients live.
#
# Used by deploy/docker-compose.yml. Build from the repo root:
#   docker build -t antiartex:local .
FROM python:3.13-slim-bookworm

# Build tools for antiartex-core (C daemon); ca-certificates for pip.
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential make ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . /app

# Build the frozen engine offline (skip its Python test suite in the image;
# it is exercised in CI / local build). Produces antiartex-core/build/.
RUN ANTIARTEX_SKIP_TESTS=1 bash antiartex-core/build.sh

# Install the CLI.
RUN pip install --no-cache-dir .

# Point the detector at the engine built above.
ENV ANTIARTEX_CORE=/app/antiartex-core/build

# Default: alert-only on the shared nginx access log (compose can override).
ENTRYPOINT ["antiartex"]
CMD ["monitor", "/var/log/nginx/access.log", "--mode", "alert"]
