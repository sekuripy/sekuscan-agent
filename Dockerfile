# SekuScan agent image, for linux/amd64 and linux/arm64. The base is the
# Playwright release in requirements.lock, pinned by digest.
FROM mcr.microsoft.com/playwright/python:v1.66.1-noble@sha256:1d5f6a9023d01cfbde83df74ac04bd7993bdde2ca3533ae78d1d06db8a2bc9f2

COPY . /src
# The image has no venv module; its own Playwright is in the system Python.
RUN pip3 install --no-cache-dir --break-system-packages -c /src/requirements.lock /src \
 && rm -rf /src

# Not root: the browser sandbox cannot run as root.
USER pwuser
ENTRYPOINT ["sekuscan-agent"]
