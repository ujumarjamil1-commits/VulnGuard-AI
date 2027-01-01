FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY vulnguard-ai-backend-v2.py .
RUN useradd -m vulnguard && chown -R vulnguard /app
USER vulnguard
EXPOSE 7860
ENV GRADIO_SERVER_NAME=0.0.0.0 GRADIO_SERVER_PORT=7860
CMD ["python", "vulnguard-ai-backend-v2.py"]
