FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH=/usr/bin/chromium

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends libatomic1 chromium \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --create-home xss \
    && mkdir -p /data \
    && chown -R xss:xss /app /data

COPY xss_killer ./xss_killer

USER xss

EXPOSE 8080 8081

CMD ["python", "-m", "xss_killer"]
