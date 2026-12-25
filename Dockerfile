FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    aria2 ffmpeg gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
WORKDIR /app/app
RUN mkdir -p data work
CMD ["python", "bot.py"]
