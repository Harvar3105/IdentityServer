# IdentityServer

A reusable authentication and authorization server: user accounts, roles, JWT access tokens and
rotating refresh tokens. One Docker image is deployed as a separate container per client project,
each with its own database and configuration.

- Architecture, configuration keys and HTTP API: [PROJECT_STRUCTURE.md](PROJECT_STRUCTURE.md)
- Running tests and code coverage: [TESTING.md](TESTING.md)

## Requirements

- [.NET 10 SDK](https://dotnet.microsoft.com/download) — for local runs and tests
- [Docker](https://docs.docker.com/get-docker/) with Docker Compose — for PostgreSQL and deployment

## Configuration files

All configuration of an instance lives in [instances/](instances/). Only the templates are committed;
the real files are git-ignored.

| Real file (git-ignored)                  | Template                                                   | Purpose                                                    |
|------------------------------------------|------------------------------------------------------------|------------------------------------------------------------|
| `instances/.env`                         | [example.env](instances/example.env)                       | Docker Compose: port, environment, PostgreSQL mode and password |
| `instances/appsettings.json`             | [appsettingsExample.json](instances/appsettingsExample.json) | Application settings in Production                       |
| `instances/appsettings.Development.json` | [appsettingsExample.json](instances/appsettingsExample.json) | Application settings in Development                      |
| `instances/roles.json`                   | [rolesExample.json](instances/rolesExample.json)           | Roles of the instance, every environment                   |
| `instances/users.json`                   | [usersExample.json](instances/usersExample.json)           | Seed users, Development only (optional)                    |

How the files reach the application:

- **Local run** (`dotnet run`): the build copies `instances/*.json` to `config/` next to the binaries.
  Restart the server after editing them.
- **Docker**: `docker-compose.yml` mounts `instances/` into the container as `/app/config`, so the image
  contains no configuration. Restart the container after editing them.

The application stops at startup with an explicit error if a required key is missing.

### Values to change

- `instances/.env`
  - `AUTH_PORT` — host port of the server.
  - `POSTGRES_PASSWORD` — password of the PostgreSQL superuser `postgres`. The application connects
    as `postgres` and creates its database on the first start, so it must match `Password` in the
    connection strings of `appsettings*.json`.
  - `COMPOSE_PROFILES`, `DB_PORT` — mode and host port of the PostgreSQL, see
    [PostgreSQL modes](#postgresql-modes).
- `instances/appsettings*.json`
  - `ConnectionStrings:DefaultConnection` — an Npgsql connection string,
    `Host=postgres;Port=5432;Database=<name>;Username=postgres;Password=<POSTGRES_PASSWORD>`. The host is
    `postgres` when the server runs in Docker; with `dotnet run` use `Host=localhost;Port=<DB_PORT>`.
  - `Security:JWTSecret` — a unique random value of at least 32 bytes, e.g. `openssl rand -base64 48`.
  - `Security:JWTIssuer` / `Security:JWTAudience` — the values the client project validates.
  - `Security:AllowedOrigins` — browser origins of the client project.
  - `Security:TrustedProxies` — addresses of the client project's BFF (or reverse proxy) that forwards
    the user's IP in `X-Forwarded-For`; without it every user shares the BFF's rate limit. Only the
    rightmost header entry is used, and only for requests from these addresses. List exact addresses:
    a network such as the whole `shared-network` subnet also trusts every other container on it and,
    for the published `AUTH_PORT`, possibly the Docker gateway, so their callers could spoof their IP.
    For `dotnet run` with a BFF on the same machine use `[ "127.0.0.1", "::1" ]`.
- `instances/roles.json` and `instances/users.json` — every seed user role must be listed in
  `Roles:Available`, and seed passwords must satisfy `Security:Password`.

Any key can also be overridden by an environment variable with `__` between sections,
e.g. `Security__JWTExpiration=30`.

## Quick start

Run from the repository root (Bash or Git Bash).

### 1. Create the configuration

```bash
cp instances/example.env instances/.env
cp instances/appsettingsExample.json instances/appsettings.json
cp instances/appsettingsExample.json instances/appsettings.Development.json
cp instances/rolesExample.json instances/roles.json
cp instances/usersExample.json instances/users.json
```

Then edit the copies as described in [Values to change](#values-to-change).
For a local run, set `Host=localhost;Port=<DB_PORT>` in `appsettings.Development.json`.

### 2a. Run in Docker

The server and its PostgreSQL run in one compose stack named `identityserver`:

```bash
docker network create shared-network 2>/dev/null || true
docker compose --env-file instances/.env up -d --build
```

`shared-network` lets containers of client projects reach the server as `authserver:8080`; the
database is only on the stack's own network.

PostgreSQL starts first, then the server starts, creates its database, applies
migrations and creates the roles. The server listens on `http://localhost:<AUTH_PORT>`. With
`ASPNETCORE_ENVIRONMENT=Development` in `instances/.env`, seed users are created and Swagger UI is
available at `http://localhost:<AUTH_PORT>/swagger`.

Useful commands:

```bash
docker compose --env-file instances/.env logs -f authserver   # server logs
docker compose --env-file instances/.env restart authserver   # apply configuration changes
docker compose --env-file instances/.env down                 # stop the stack (data is kept in persistent mode)
```

#### PostgreSQL modes

`COMPOSE_PROFILES` in `instances/.env` selects how the stack runs PostgreSQL:

| Mode         | Data                                                         | Restart              |
|--------------|--------------------------------------------------------------|----------------------|
| `persistent` | kept in the `identityserver_postgres_data` volume            | with Docker          |
| `test`       | inside the container; `down` deletes all databases           | no                   |
| empty        | no PostgreSQL in the stack; connection strings point to an external one | —     |

In both modes the database is reachable as `postgres`, so connection strings do not change. Stop the
stack before switching modes:

```bash
docker compose --env-file instances/.env down
# change COMPOSE_PROFILES in instances/.env
docker compose --env-file instances/.env up -d
```

`POSTGRES_PASSWORD` only takes effect when the `identityserver_postgres_data` volume is created. If
the server fails with `password authentication failed for user "postgres"`, the volume was created with
another password: put that password into `instances/.env` and the connection strings, or remove the
volume (`docker volume rm identityserver_postgres_data`, deletes all databases) so that it is created again.

### 2b. Or run locally

Start only PostgreSQL from the stack, then the server with `dotnet run`:

```bash
docker network create shared-network 2>/dev/null || true
docker compose --env-file instances/.env up -d postgres       # postgres-test in test mode
dotnet run --project IdentityServer --launch-profile http
```

Swagger UI: <http://localhost:5078/swagger>. Use `--launch-profile https` to also listen on
`https://localhost:7066`.

### 3. Check that it works

```bash
curl -X POST http://localhost:5078/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username":"test","email":"test@example.com","password":"Passw0rd1"}'
```

For Docker, replace `5078` with `AUTH_PORT`.
