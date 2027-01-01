FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUTF8=1 PYTHONUNBUFFERED=1 TZ=Asia/Shanghai
WORKDIR /app
RUN --mount=type=bind,source=deploy,target=/deps \
    set -eu; \
    if [ -d /deps/wheelhouse ]; then set -- --no-index --find-links=/deps/wheelhouse; fi; \
    python -m pip --isolated --disable-pip-version-check install --no-cache-dir \
      --require-hashes --only-binary=:all: "$@" -r /deps/linux.lock && python -m pip check
COPY --chmod=0644 *.py products.txt mapping_sources.json version_profiles.json public_references.json dashboard.html ./
CMD ["python","monitor.py","--watch","15"]
