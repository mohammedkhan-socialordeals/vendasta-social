FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Run as an unprivileged user. /data holds the key, client folders, logs and counters.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
 && mkdir /data && chown 10001:10001 /data && chmod 700 /data

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY vsocial ./vsocial

USER 10001
ENV VSOCIAL_DATA_DIR=/data
VOLUME /data
EXPOSE 8765
CMD ["python", "-m", "vsocial", "serve"]
