# Use official lightweight Python image
FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Copy requirements and install
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the rest of the application
COPY . .

# Expose port 7860 (Hugging Face Spaces standard port)
EXPOSE 7860

# Run the application (binding to 0.0.0.0 and port 7860)
CMD ["gunicorn", "-b", "0.0.0.0:7860", "app:app"]
