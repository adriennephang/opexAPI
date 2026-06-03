
FROM artifactory-pd-infra.aks.aze1.cloud.geico.net/mvp-billing-container-all/python/geico-python:3.12-slim-bullseye AS base

FROM base AS final

# geico-python runs as non-root by default; cert install, pip, and chown need root.
USER root

# Install the certificates
ADD https://artifactory-pd-infra.aks.aze1.cloud.geico.net/artifactory/core-pki-all/pems/GEICO_AND_ZSCALER_ROOT_CERTS.tar.gz /tmp/certs.tgz
RUN tar --wildcards -xzf /tmp/certs.tgz -C /usr/local/share/ca-certificates '*.crt' && \
    update-ca-certificates && \
    rm /tmp/certs.tgz

ENV REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt

ENV HTTP_PROXY=http://cnfappproxy.geico.net:80
ENV HTTPS_PROXY=http://cnfappproxy.geico.net:80

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# UID/GID 1000 matches ACS spec securityContext.runAsUser and chown above.
RUN mkdir -p /app/.cache /data/cache \
    && chown -R 1000:1000 /app /data/cache

USER 1000:1000

EXPOSE 8000

CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000"]
