FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY requirements.txt requirements-dev.txt ./
ARG INSTALL_DEV=0
RUN pip install -r requirements.txt && if [ "$INSTALL_DEV" = "1" ]; then pip install -r requirements-dev.txt; fi

RUN useradd --system --uid 10001 --home /app phishwatch && mkdir -p /data/nrd && chown -R phishwatch /data
COPY --chown=phishwatch . .
USER phishwatch

EXPOSE 8000
CMD ["uvicorn", "app.web.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
