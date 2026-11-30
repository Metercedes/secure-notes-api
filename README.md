# Secure Notes API

A Java REST service for personal notes. Access tokens authenticate requests, and the service checks ownership before returning or changing a note. A missing record and a record owned by another account both produce HTTP 404.

Refresh tokens are random values stored as SHA-256 digests. Issuance, rotation and logout lock the same account row. If two requests present the same refresh token concurrently, one can rotate it. The other detects reuse and revokes the account’s remaining refresh tokens. Access tokens already issued remain valid until expiry.

## Run and test

Use JDK 25 and the included Gradle wrapper.

```sh
export SECURITY_JWT_SECRET="$(openssl rand -base64 48)"
./gradlew bootRun
```

The default database is a local H2 file. Flyway applies the checked-in migrations and Hibernate validates the resulting schema. The HTTP verification script uses a separate in-memory database.

```sh
./gradlew clean build cyclonedxDirectBom
python3 scripts/check_http.py build/libs/secure-notes-api-1.0.0.jar
```

The build enforces 70% instruction coverage. Integration tests cover concurrent refresh, logout, role and ownership decisions and partial note updates. The HTTP check launches the packaged API on loopback and verifies headers and a synthetic account's note lifecycle.

## HTTP interface

The [OpenAPI contract](docs/openapi.yaml) describes the request bodies, responses and access requirements for all 13 operations.

| Routes | Access and behaviour |
| --- | --- |
| `POST /api/auth/register`, `/api/auth/login` | Registration and sign-in return an access token and a refresh token. |
| `POST /api/auth/refresh` | Exchanges a single-use refresh token for a new pair. |
| `POST /api/auth/logout` | A bearer-authenticated request revokes the account's refresh tokens. |
| `GET`, `POST /api/notes` | List or create notes for the authenticated account. |
| `GET`, `PUT`, `PATCH`, `DELETE /api/notes/{id}` | Operate on an owned note. PATCH preserves omitted fields. |
| `/api/admin/**` | Administrative routes require the administrator role. |

The [threat model](docs/threat-model.md) covers proxy trust, rate limits and the lifetime of each credential. CI runs CodeQL and Grype. Grype’s JSON report records the package matches and the build-specific assessment of the Tomcat clustering advisory.
