FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml mcp_doctor.py README.md ./
RUN pip install --no-cache-dir .
RUN useradd -m appuser
USER appuser
HEALTHCHECK --interval=30s --timeout=3s CMD python3 -c "import mcp_doctor; print('ok')" || exit 1
ENTRYPOINT ["python3", "mcp_doctor.py"]
