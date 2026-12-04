# Leash: one image for the gateway and the demo (hub, CRM).
#   docker build -t leash-mcp .
#   docker run -p 8702:8702 -v $PWD/leash.yaml:/config/leash.yaml leash-mcp
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Install dependencies first so code edits do not bust the layer cache.
COPY pyproject.toml README.md LICENSE ./
COPY leash/ ./leash/
RUN pip install ".[demo]"

# Demo stack (hub, fake CRM, dashboard) and a seeded CRM database.
COPY demo/ ./demo/
RUN python demo/seed.py > /dev/null

# Default config. Mount your own at /config/leash.yaml to override.
RUN mkdir -p /config /data && cp leash/examples/leash.yaml /config/leash.yaml

EXPOSE 8700 8701 8702
CMD ["leash", "run", "-c", "/config/leash.yaml", "--host", "0.0.0.0", "--port", "8702"]
