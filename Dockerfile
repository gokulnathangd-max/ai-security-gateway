FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN pip install --no-cache-dir --upgrade pip

# Create secure non-root user
RUN useradd -m -s /bin/bash gateway_user

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY engine/ /app/engine/

RUN chown -R gateway_user:gateway_user /app

EXPOSE 8000

USER gateway_user

CMD ["uvicorn", "engine.app:app", "--host", "0.0.0.0", "--port", "8000"]
