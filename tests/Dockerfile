FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY clawarmor_v8.py /app/clawarmor_v8.py
COPY tests/test_clawarmor_v8.py /app/tests/test_clawarmor_v8.py

RUN pip install --no-cache-dir cryptography==44.0.0 certifi==2025.1.31

CMD ["python", "-m", "unittest", "discover", "-s", "/app/tests", "-p", "test_*.py", "-v"]
