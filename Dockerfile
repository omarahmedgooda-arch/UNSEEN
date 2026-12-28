# Stage 1: build the React frontend
FROM node:22-alpine AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Stage 2: Nuclei binary + its templates (downloaded once, at build time).
# The nuclei binary is a static Go executable, so it runs on the slim Debian image below.
FROM projectdiscovery/nuclei:latest AS nuclei
RUN nuclei -update-templates -update-template-dir /nuclei-templates && test -d /nuclei-templates

# Stage 3: Python backend + lab tools (Nmap, exiftool, Nuclei)
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends nmap libimage-exiftool-perl libarchive-zip-perl \
    && rm -rf /var/lib/apt/lists/*
# Active engine: Nuclei + its templates (used only on the lab / owner-verified / approved targets, see scope.py).
COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=nuclei /nuclei-templates /opt/nuclei-templates
WORKDIR /app
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY backend/ backend/
COPY lab/ lab/
COPY --from=web /web/dist frontend/dist
WORKDIR /app/backend
ENV UNSEEN_DATA_DIR=/data \
    UNSEEN_LAB_URL=http://unseen.test \
    UNSEEN_NUCLEI_TEMPLATES=/opt/nuclei-templates
EXPOSE 8000
# --proxy-headers: trust X-Forwarded-Proto from our Nginx so the app knows requests arrived over HTTPS
# (needed for Secure cookies and the Google OAuth redirect). The app is never exposed directly, only via Nginx.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
