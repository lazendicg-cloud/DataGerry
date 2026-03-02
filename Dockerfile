# ============================================
# DataGerry Production Dockerfile
# ============================================

# Stage 1: Build Frontend
FROM node:20-alpine AS frontend-builder

WORKDIR /app/frontend

# Copy frontend files
COPY app/package*.json ./
COPY app/angular.json ./
COPY app/tsconfig*.json ./
COPY app/.browserslistrc ./
COPY app/.editorconfig ./

# Install dependencies
RUN npm ci --legacy-peer-deps

# Copy source code
COPY app/src ./src
COPY app/.gitignore ./

# Build Angular application
RUN npm run prod

# Stage 2: Python Backend Builder
FROM python:3.12-slim AS backend-builder

# Install build dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    g++ \
    make \
    libpq-dev \
    libcairo2-dev \
    cmake \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy requirements and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

# Stage 3: Production Runtime
FROM python:3.12-slim AS production

# Security: Create non-root user
RUN groupadd -r datagerry && useradd -r -g datagerry datagerry

# Install runtime dependencies
RUN apt-get update && apt-get install -y \
    libpq5 \
    libcairo2 \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy Python dependencies from builder
COPY --from=backend-builder /root/.local /home/datagerry/.local

# Copy application code
COPY cmdb/ ./cmdb/
COPY etc/ ./etc/
COPY contrib/ ./contrib/
COPY LICENSE ./
COPY README.md ./

# Copy built frontend to Flask static folder
COPY --from=frontend-builder /app/frontend/dist/datagerry-app/browser/* ./cmdb/interface/net_app/datagerry-app/

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV PATH=/home/datagerry/.local/bin:$PATH
ENV APP_HOME=/app
ENV PYTHONPATH=/app

# Create necessary directories
RUN mkdir -p /var/log/datagerry /var/lib/datagerry /etc/datagerry && \
    chown -R datagerry:datagerry /var/log/datagerry /var/lib/datagerry /app

# Switch to non-root user
USER datagerry

# Expose port
EXPOSE 4000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD curl -f http://localhost:4000/ || exit 1

# Use the full DataGerry process management system with local mode enabled
# This properly initializes the database and creates admin user
CMD ["python", "-m", "cmdb", "--local", "--start"]
