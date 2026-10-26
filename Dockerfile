FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1

# openssl: the server shells out to it to create the self-signed TLS cert
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir pyelftools tzdata

WORKDIR /app

COPY patch_firmware.py /app/
COPY server/ /app/server/
COPY captures/firmware/by-version/awair-element-1.6.1.elf /app/stock/awair-element-1.6.1.elf
COPY entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

VOLUME /state

ENTRYPOINT ["/app/entrypoint.sh"]
