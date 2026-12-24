FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    aria2 clamav clamav-freshclam gcc libc6-dev \
    && freshclam || true \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
WORKDIR /app/app
RUN mkdir -p data work
CMD ["python", "bot.py"]
