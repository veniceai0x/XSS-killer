FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
    && playwright install --with-deps chromium \
    && useradd --create-home xss \
    && mkdir -p /data \
    && chown -R xss:xss /app /data \
    && chmod -R a+rX /ms-playwright

COPY xss_killer ./xss_killer

USER xss

EXPOSE 8080 8081

CMD ["python", "-m", "xss_killer"]
