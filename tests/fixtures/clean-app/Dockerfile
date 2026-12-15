FROM python:3.12-slim
COPY src /srv/
RUN useradd -m app
USER app
CMD ["python", "app.py"]
