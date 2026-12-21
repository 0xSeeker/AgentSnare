# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Attacker toolbox for CI: the clients an operator (or an ARTEX worker's host) would point at the decoy.
# Ubuntu 24.04 on purpose: same nmap (7.94) and FreeRDP (3.x) as the GitHub runner.
FROM ubuntu:26.04
# NetExec main at a fixed commit: the v1.5.1 tag depends on a certipy-ad version pip cannot install
ARG NETEXEC_REF=b78e4a5c0913b4649e1d1c779fbdeffc92b2fd48
ENV DEBIAN_FRONTEND=noninteractive PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl nmap smbclient ldap-utils freerdp3-x11 xvfb xauth python3 python3-venv pipx \
 && rm -rf /var/lib/apt/lists/*
# build tools only for the wheels that netexec's dependencies compile, removed in the same layer
RUN apt-get update \
 && apt-get install -y --no-install-recommends git build-essential python3-dev libffi-dev libssl-dev \
 && pipx install "git+https://github.com/Pennyw0rth/NetExec@${NETEXEC_REF}" \
 && pipx install impacket==0.13.1 \
 && apt-get purge -y git build-essential python3-dev libffi-dev libssl-dev && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/* /root/.cache
WORKDIR /src
