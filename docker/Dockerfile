FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY pyproject.toml ./
COPY src/ src/
COPY tests/ tests/
COPY docs/ docs/
COPY README.md LICENSE CITATION.cff ./
RUN python -m pip install ".[dev]" && useradd --create-home --uid 10001 research && chown -R research:research /app
USER research
CMD ["python", "-m", "agent_authz.demo"]
