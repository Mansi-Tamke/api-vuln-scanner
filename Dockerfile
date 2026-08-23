# Vulnerable API Testbed — container image.
#
# Binds to 0.0.0.0 inside the container (required for Docker networking),
# but docker-compose publishes the port to 127.0.0.1 only, so the
# deliberately vulnerable service is never reachable from the network.

FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY testbed/ ./testbed/
COPY ground_truth.json .

RUN useradd --create-home --shell /usr/sbin/nologin appuser \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 8010

CMD ["python", "-m", "uvicorn", "testbed.main:app", "--host", "0.0.0.0", "--port", "8010"]