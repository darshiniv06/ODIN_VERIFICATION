FROM python:3.11-slim

# Install dependencies (curl, git, tar) + a real headless-capable Chromium
# for LoxsAdapter's Selenium-based XSS corroboration / PoC screenshot
# capture (hackathon novelties #1 and #4 -- selenium alone in
# requirements.txt is not enough, it also needs an actual browser binary
# on PATH inside this container). chromium-driver is installed alongside
# so webdriver-manager's network fetch is a fallback, not a hard
# dependency, in an offline/restricted build environment.
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    ca-certificates \
    chromium \
    chromium-driver \
    && rm -rf /var/lib/apt/lists/*

ENV CHROME_BIN=/usr/bin/chromium \
    CHROMEDRIVER_PATH=/usr/bin/chromedriver

# Download and install Dalfox XSS scanner tool (pre-compiled Go binary)
RUN curl -sSL https://github.com/hahwul/dalfox/releases/download/v2.9.0/dalfox_2.9.0_linux_amd64.tar.gz | tar -xz -C /usr/local/bin dalfox

# Confirm Dalfox binary works
RUN dalfox version

WORKDIR /app

# Install python requirements
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source
COPY . .

EXPOSE 8000

# Start FastAPI application
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
