# r360 container image (Azure Container Apps). Built and deployed by tools/Publish-R360Image.ps1.
FROM node:22-alpine
ENV NODE_ENV=production PORT=8080 HOST=0.0.0.0
WORKDIR /app
COPY package.json package-lock.json ./
# npm, npx and corepack are removed after install: the app never calls them, and the npm CLI carries its own
# vulnerable packages (CodeScanner 360 / Grype). apk upgrade takes the base image's OS fixes.
RUN apk upgrade --no-cache && npm ci --omit=dev && npm cache clean --force \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
# PowerShell 7 and ExchangeOnlineManagement: Group requests make distribution lists and mail-enabled security groups in
# Exchange Online, which Microsoft Graph cannot create (server/exchange-groups.mjs). Pinned versions; bump both here.
ARG PWSH_VERSION=7.6.11
ARG EXO_VERSION=3.6.0
RUN apk add --no-cache ca-certificates less ncurses-terminfo-base krb5-libs libgcc libintl libssl3 libstdc++ tzdata zlib icu-libs curl \
 && curl -fsSL -o /tmp/pwsh.tgz "https://github.com/PowerShell/PowerShell/releases/download/v${PWSH_VERSION}/powershell-${PWSH_VERSION}-linux-musl-x64.tar.gz" \
 && mkdir -p /opt/microsoft/powershell/7 /opt/microsoft/powershell/Modules \
 && tar zxf /tmp/pwsh.tgz -C /opt/microsoft/powershell/7 && rm /tmp/pwsh.tgz \
 && chmod +x /opt/microsoft/powershell/7/pwsh && ln -s /opt/microsoft/powershell/7/pwsh /usr/bin/pwsh \
 && pwsh -NoLogo -NoProfile -NonInteractive -Command "Save-Module -Name ExchangeOnlineManagement -RequiredVersion \$env:EXO_VERSION -Path /opt/microsoft/powershell/Modules -Repository PSGallery -Force" \
 && apk del curl
ENV PSModulePath=/opt/microsoft/powershell/Modules POWERSHELL_TELEMETRY_OPTOUT=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 R360_PWSH=/usr/bin/pwsh
COPY server ./server
COPY public ./public
COPY config ./config
USER node
EXPOSE 8080
CMD ["node", "server/index.mjs"]
