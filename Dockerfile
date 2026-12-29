FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUTF8=1 PYTHONUNBUFFERED=1 TZ=Asia/Shanghai
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py products.txt mapping_sources.json version_profiles.json public_references.json dashboard.html ./
CMD ["python","monitor.py","--watch","15"]
