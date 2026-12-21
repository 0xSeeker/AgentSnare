# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# artexkilla - ARTEX tripwire honeypot (T-Pot style image: docker/<name>/Dockerfile + dist/)
FROM python:3.15-alpine
# apk upgrade: take the base image's pending security fixes at build time (Trivy gates on fixable HIGH/CRITICAL)
RUN apk upgrade --no-cache && apk add --no-cache openssl && \
    addgroup -g 2000 tpot && adduser -S -D -H -u 2000 -G tpot -h /opt/artexkilla tpot && \
    mkdir -p /opt/artexkilla /data/artexkilla/log && chown -R 2000:2000 /data/artexkilla
COPY dist/artexkilla /opt/artexkilla/artexkilla
WORKDIR /opt/artexkilla
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 2000:2000
EXPOSE 8080 8445 8389 3389
# No container health probe on purpose: a probe connection would itself be logged as an attack.
STOPSIGNAL SIGINT
CMD ["python3", "-m", "artexkilla"]
