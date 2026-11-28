# OpsPilot container image: a second way to deploy, next to Streamlit Community Cloud.
#
#   docker build -t opspilot .
#   docker run --rm -p 8501:8501 --env-file .env opspilot
#
# Secrets are passed in at run time (--env-file or -e). They are never copied
# into the image: see .dockerignore.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Install the pinned dependencies first, so this layer is reused when only code changes.
COPY requirements.txt .
RUN pip install -r requirements.txt

# Copy only what the app needs to run.
COPY app.py code_freshness.py ./
COPY .streamlit/config.toml .streamlit/config.toml
COPY opspilot opspilot
COPY samples samples
COPY saved_runs saved_runs

# Run as an unprivileged user, not as root.
RUN useradd --create-home --uid 10001 appuser && chown -R appuser /app
USER appuser

EXPOSE 8501
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8501/_stcore/health', timeout=4)"

CMD ["streamlit", "run", "app.py", "--server.address=0.0.0.0", "--server.port=8501", "--server.headless=true"]
