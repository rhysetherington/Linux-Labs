FROM python:3.12-slim

# lxml needs libxml2/libxslt at runtime; build wheels usually cover this, but
# keep the runtime libs available for the slim base.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libxml2 libxslt1.1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY src ./src
RUN pip install --no-cache-dir -e .

# Reports are written to a mounted volume; nothing else persists.
ENV DWM_TOR_PROXY="socks5h://tor:9050"

ENTRYPOINT ["dwm"]
CMD ["--help"]
