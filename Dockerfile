# SekuScan agent image, for linux/amd64 and linux/arm64. The base is the
# Playwright release in requirements.lock, pinned by digest.
FROM mcr.microsoft.com/playwright/python:v1.66.0-noble@sha256:3bf4f79ee1a783259b966e0b6f5ec2275c50090afdcb08b12bb4cc03d53396d0

COPY . /src
# The image has no venv module; its own Playwright is in the system Python.
RUN pip3 install --no-cache-dir --break-system-packages -c /src/requirements.lock /src \
 && rm -rf /src

# Not root: the browser sandbox cannot run as root.
USER pwuser
ENTRYPOINT ["sekuscan-agent"]
