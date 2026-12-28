# Administration and sync history

This fork extends the existing Tabby API. Build from this checkout to include the new endpoints. The upstream image referenced in the original README does not contain them.

## Upgrade

1. Back up the database, configuration directory and image tag. Protect these files like live credentials. Existing rows can contain bearer tokens, connection metadata and vault material.
2. Build with `docker build -t rtabby:local .` or use Cargo with the appropriate database features. Keep the existing database URL and users file. Directory-only installations can use a file containing `users: []`.
3. Configure the environment below. Put the backend on a private network behind an HTTPS reverse proxy. Restrict access to the Docker socket, any proxy dashboard, configuration files and logs.
4. Start one instance to apply the embedded Diesel migrations. Verify the migration before starting more replicas. Both SQLite and MySQL migrations add tables and columns. Keep an independent database backup and test disaster recovery.
5. Check unauthenticated access, a permitted and a denied admin, a test sync account, a restore and revocation. Test with disposable accounts. A production token grants access to the owner's configurations.

For rollback, stop new writes and preserve the current database. An older binary cannot enforce the new policies or maintain the revision counter. Restore the matching pre-upgrade backup if rolling back the schema. Reconcile newer writes before resuming service. Down migrations remove settings, history and managed accounts.

## Admin console

The console is at `/admin/`. Set `ADMIN_MODE` independently of the sync user source.

| Mode | Required configuration |
| --- | --- |
| `off` (default) | No admin routes |
| `local` | `ADMIN_TOKEN` for direct bearer login over HTTPS |
| `proxy` | `ADMIN_ORIGIN` such as `https://sync.example.org` without trailing slash, `ADMIN_GROUP` and `ADMIN_PROXY_TOKEN` |

Generate independent opaque secrets for every credential, for example with `openssl rand -hex 32`. Never reuse a sync UUID. Keep secrets outside the repository. Local admin credentials stay in browser memory until sign-out, page unload or 15 minutes of inactivity. Treat local login as a shared administrator credential. For individual identities, MFA and sign-in records use a group-restricted identity provider.

### Authentik or LDAP-backed login

Use a [single-application forward auth provider](https://docs.goauthentik.io/add-secure-apps/providers/proxy/forward_auth/) with the public HTTPS origin as external host. Bind the admin application only to the intended administrator group, set its launch URL to the console and attach the provider to a proxy outpost. Enforce MFA and short sessions at the identity provider.

For [Traefik](https://docs.goauthentik.io/add-secure-apps/providers/proxy/server_traefik/), route the outpost callback path to the outpost. Apply these steps in order to the entire admin path, including the API.

1. Rate-limit requests and remove inbound identity headers, Authorization and `X-Rtabby-Proxy-Token`.
2. Run forward auth. Replace `X-Authentik-Username` and `X-Authentik-Groups` with the outpost response. Group names are pipe-separated and matched exactly.
3. Only on a successful check, inject the server-only `X-Rtabby-Proxy-Token` matching `ADMIN_PROXY_TOKEN`. Never send this value to the browser. Restrict all other ingress to the backend.
4. Preserve Origin and the console's `X-Rtabby-Request: admin` header. The API checks the origin on writes. Keep the sync and SCIM paths on bearer authentication.

LDAP deployments can use a directory source in Authentik or a trusted gateway implementing the same header contract. There is no direct LDAP bind. Proxy sign-out uses the Authentik outpost path. Access changes take effect after the proxy refreshes its session. Revoke active sessions at the provider when urgent.

## Sync accounts

| USER_MODE | Accepted accounts |
| --- | --- |
| `local` (default) | YAML, locally managed, configured third-party login |
| `hybrid` | Local sources plus SCIM |
| `directory` | SCIM only |

The console lists account and configuration metadata. Create a local user or rotate an active managed account's token to display a UUID and a locally generated QR code once. Rotation immediately invalidates the previous credential. The view closes after two minutes. The UUID remains valid until revoked. Only a digest is stored for new managed tokens. Transfer the code privately, check the server address in Flutabby and scan from the token field. Suspension blocks local access until resumed. Rotate a compromised credential before further use. Existing YAML and OAuth users stay under their original management.

### Authentik provisioning

For hybrid or directory mode, set `SCIM_TOKEN` and `SCIM_GROUP`. Use a separate [SCIM provider](https://docs.goauthentik.io/add-secure-apps/providers/scim/) as a backchannel on a dedicated sync application. Configure the endpoint as `https://sync.example.org/scim/v2`, bearer authentication, certificate verification and the standard user and group mappings. Disable discovery and exclude service accounts. Bind application access to the sync group **and** limit the provider's group filter to that one group. Check the effective user list before starting synchronization.

The service implements ServiceProviderConfig, Users and one Groups resource with POST, GET, PUT, DELETE and simple quoted equality filters. It advertises full replacement without PATCH. Users need a stable externalId, userName, active status and membership in the named group. A provisioned user receives no usable token until an admin issues one. Group removal, deactivation and deletion revoke issued tokens when the SCIM update arrives. Reactivation requires a fresh token. Data stays attached to the stable identity. Monitor provisioning errors and delivery delays. Directory sync cannot grant console access.

## Sync operations

* GET `/api/1/configs/{id}` returns a strong ETag. Send it verbatim as If-Match on PATCH or DELETE. An outdated revision returns 412. Reload and merge before retrying. Legacy clients may omit the condition and can still overwrite earlier changes.
* GET and PUT `/api/1/configs/{id}/flutabby` use a separate ETag. PUT requires If-Match (428 if missing). The JSON object accepts language, defaultThemeId, terminalFontScale, terminalQuickKeys, showNewTerminalButton and showRecentConnections. This document is readable by the server. Keep secrets out of it.
* Each successful save or restore keeps the previous document in the same transaction. The 30 most recent previous versions of each kind are retained. The console restores a revision as a new version, with an If-Match check. It does not display document contents. Deleting a configuration also deletes both histories. These snapshots cannot recover a deleted configuration or a failed database.

## Verification

Run `cargo test --no-default-features --features sqlite-bundle` for isolated tests. With MySQL client libraries installed, also run `cargo test -F sqlite-bundle` and `cargo clippy -F sqlite-bundle --all-targets -- -D warnings`. Use a disposable database for HTTP integration tests.
