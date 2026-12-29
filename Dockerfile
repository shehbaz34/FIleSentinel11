# Use Python 3.12 slim image
FROM python:3.12-slim

# Set working directory inside the container
WORKDIR /app

# Install system dependencies needed by yara-python and python-magic/libmagic
RUN apt-get update && apt-get install -y --no-install-recommends \
    libmagic1 \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first so Docker caches the pip install layer
COPY requirements.txt .

# Install Python packages
RUN pip install --no-cache-dir -r requirements.txt

# Copy the rest of the project (backend/, trained_models/, etc.)
COPY . .

# Expose port 8000 (match this in Northflank Networking)
EXPOSE 8000

# Start FastAPI with Uvicorn
CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
