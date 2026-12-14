# Full CyberScope (scanner + UI). Not for serverless hosts: scans run in a worker process with git.
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 cyberscope

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY cyberscope ./cyberscope
RUN pip install --no-cache-dir .

USER cyberscope
ENV CYBERSCOPE_DATA_DIR=/home/cyberscope/data
EXPOSE 8000
# Add your public hostname when deploying, e.g. -e CYBERSCOPE_ALLOWED_HOSTS=scope.example.com
CMD ["cyberscope", "--host", "0.0.0.0", "--port", "8000"]
