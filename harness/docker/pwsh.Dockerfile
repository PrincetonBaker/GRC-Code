# syntax=docker/dockerfile:1
# Optional: PowerShell with PSScriptAnalyzer and Pester, for running the full
# Windows MDM harness on Linux. Needs access to the PowerShell Gallery.
# Behind a TLS-inspecting proxy, pass its CA: --secret id=ca,src=/path/ca.crt
#   docker build -t grc-coder/pwsh -f harness/docker/pwsh.Dockerfile .
#   GRC_PWSH_IMAGE=grc-coder/pwsh python -m harness validate-all
FROM mcr.microsoft.com/powershell:latest
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then cp /run/secrets/ca /usr/local/share/ca-certificates/proxy-ca.crt && update-ca-certificates >/dev/null; fi && \
    pwsh -NoLogo -NoProfile -Command \
    "\$ErrorActionPreference = 'Stop'; \
     Set-PSRepository PSGallery -InstallationPolicy Trusted; \
     Install-Module PSScriptAnalyzer -Scope AllUsers -Force; \
     Install-Module Pester -MinimumVersion 5.5 -Scope AllUsers -Force -SkipPublisherCheck"
