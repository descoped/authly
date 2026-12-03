FROM python:3.15-alpine

WORKDIR /app

# Install dependencies
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy proxy scripts
COPY pg_proxy.py redis_proxy.py ./

# Make scripts executable
RUN chmod +x pg_proxy.py redis_proxy.py

# Default to PostgreSQL proxy
CMD ["python", "pg_proxy.py"]
