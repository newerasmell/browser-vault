# Agent sandbox image: Python + the OpenAI client (talks to LiteLLM).
# Built once (with internet); runs without it.
FROM python:3.12-slim
RUN pip install --no-cache-dir "openai>=1.40,<3"
RUN useradd --create-home --uid 1000 agent
USER agent
WORKDIR /work
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
