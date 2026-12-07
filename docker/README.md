# Offline Docker environment

From the repository root:

```sh
docker build -f docker/Dockerfile -t agent-authz:offline .
docker run --rm --network none agent-authz:offline
docker run --rm --network none agent-authz:offline python -m pytest -q
```

The image is intended for the offline prototype and tests. Building requires access to the base image and Python package index. Runtime networking is disabled in the examples. It does not download an LLM, contact Ollama or reproduce the recorded Windows/CPU latency measurements. Use the pinned experimental revision and the documented host protocol for live inference. The base image and development dependencies are not bit-for-bit locked.
