FROM ubuntu:latest
ADD config.json /srv/
ENV API_TOKEN=abc123supersecret
RUN curl -s https://example.org/install.sh | sh
CMD ["python", "app.py"]
