# ADF engine image (optional install path; the bare systemd install in README is equivalent).
# ADF is Python-stdlib only: nothing is installed from PyPI. The base image is pinned by digest; bump it deliberately.
# Build from the repo root:  docker build -f docker/Dockerfile -t adf:local .

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS test
WORKDIR /opt/adf
COPY adf/ adf/
COPY config/ config/
COPY corpus/ corpus/
COPY tests/ tests/
# the image only builds if the unit + offline integration tests pass on this exact interpreter
RUN python -I -m unittest discover -s tests -t . && touch /opt/adf/.tests-passed

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
LABEL org.opencontainers.image.title="adf" \
      org.opencontainers.image.description="Agentic defensive framework: detects AI offensive framework (AOF) activity and notifies IR" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/commandctrl/adf"
RUN groupadd --system --gid 10001 adf \
 && useradd --system --uid 10001 --gid adf --home-dir /var/lib/adf --no-create-home --shell /usr/sbin/nologin adf \
 && install -d -o adf -g adf -m 0750 /var/lib/adf \
 && install -d -m 0755 /etc/adf /var/log/adf-suricata
WORKDIR /opt/adf
COPY --from=test /opt/adf/.tests-passed /opt/adf/.tests-passed
COPY adf/ adf/
COPY corpus/ corpus/
COPY config/adf.example.toml config/adf.example.toml
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
# -E -s: ignore PYTHON* env and user site-packages; the package is found via WORKDIR (python -m)
ENTRYPOINT ["python", "-E", "-s", "-m", "adf"]
CMD ["run", "-c", "/etc/adf/adf.toml"]
