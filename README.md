<h1 align="center">NACT</h1>

<p align="center">
  Task Manager for Coding Agents
</p>

<p align="center">
  <a href="https://nact.unacas.com"><strong>Website ↗</strong></a>
  &nbsp;·&nbsp;
  <a href="#features">Features</a>
  &nbsp;·&nbsp;
  <a href="#deployment">Deployment</a>
  &nbsp;·&nbsp;
  <a href="#development">Development</a>
</p>

## Features

- **Task management** — Track agent-reported progress and receive email notifications.

## Deployment

**Requirements:** JDK 21+, Maven, Node.js 20+ (22 recommended), Go 1.26.9+, and MySQL or MariaDB.

Commands below use Bash and start from the repository root. CLI builds also require standard utilities.

### 1. Build

```bash
npm --prefix frontend ci
npm --prefix frontend run build
mvn -f backend/pom.xml clean package
GOFLAGS=-buildvcs=false sh clients/nactcli/sync
```

Build outputs: `dist/frontend`, `dist/backend/nact.jar`, and `dist/resources/nactcli`.

### 2. Configure

Create an empty MySQL or MariaDB database and a user with permission to run migrations. Flyway creates the schema on startup.

Copy the [environment variable example](deploy/nact.env.example):

```bash
cp deploy/nact.env.example dist/backend/nact.env
chmod 600 dist/backend/nact.env
```

Edit `dist/backend/nact.env`, replacing the example domain and credentials:

- Set `NACT_PUBLIC_BASE_URL` to your public HTTPS origin, matching the address users open in their browser.
- Set `NACT_DB_URL`, `NACT_DB_USER`, and `NACT_DB_PASSWORD` for your database.
- Keep `NACT_SECURE_COOKIES=true` for HTTPS deployment.

### 3. Run

Create the first super administrator, replacing the email address. This requires a configured database and works only before a super administrator exists.

```bash
(
    cd dist
    IFS= read -r -s -p 'Administrator password: ' nact_admin_password
    printf '\n'
    printf '%s' "$nact_admin_password" | java -jar backend/nact.jar create-super-admin \
        --username superadmin --email admin@example.com --password-stdin
    unset nact_admin_password
)
```

Start the backend:

```bash
cd dist
java -jar backend/nact.jar
```

Keep `dist` as the backend's working directory so it can read the configuration and CLI resources. It listens on `127.0.0.1:1471` by default.

Serve `dist/frontend` through an HTTPS reverse proxy and forward `/api/` to the backend. See the [Nginx](deploy/nact.nginx.example.conf), [systemd](deploy/nact-api.service.example), and [frontend deployment](deploy/deploy-frontend) examples. Add your TLS certificates and HTTPS configuration to the Nginx example before production use.

**Upgrades:** Use separate build and deployment directories. Preserve the running backend's environment file, PKI material, and other runtime data.

## Development

| Directory | Stack |
| --- | --- |
| `backend/` | Spring Boot, Java |
| `frontend/` | Vue, TypeScript |
| `clients/nactcli/` | Go |

Complete the build and database setup above, then start the frontend development server from the repository root:

```bash
npm --prefix frontend run dev
```

In `dist/backend/nact.env`, set `NACT_PUBLIC_BASE_URL` to the local address printed by Vite, including its scheme and port. Use `NACT_SECURE_COOKIES=false` for local HTTP development; HTTP is supported only on loopback addresses.

In another terminal, start the backend from the repository root:

```bash
cd dist
java -jar backend/nact.jar
```

Open Vite's local address in your browser. It proxies `/api` to the backend; update [the proxy configuration](frontend/vite.config.ts) if you change the backend's address or port.

### Checks

Run from the repository root:

```bash
npm --prefix frontend run test:session-races
(cd clients/nactcli && go test ./...)
```

Passkey HTML preview generation uses Chromium or Chrome, configurable through `CHROMIUM_BIN`.
