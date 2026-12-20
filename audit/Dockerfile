FROM zricethezav/gitleaks:v8.21.2 AS gitleaks
FROM python:3.12-slim
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir bandit==1.7.10 semgrep==1.190.0 pip-audit==2.7.3 cyclonedx-bom==4.6.1 "setuptools<81"
ARG SEMGREP_RULES_REF=bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3
RUN git init -q /opt/semgrep-rules \
 && git -C /opt/semgrep-rules fetch -q --depth 1 https://github.com/semgrep/semgrep-rules "$SEMGREP_RULES_REF" \
 && git -C /opt/semgrep-rules checkout -q FETCH_HEAD
ENV SEMGREP_ENABLE_VERSION_CHECK=0
WORKDIR /work
