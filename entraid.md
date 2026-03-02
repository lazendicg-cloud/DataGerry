# Comprehensive Summary: EntraID Authentication — Backend Implementation

---

## Architecture Overview

The EntraID (Azure AD / Microsoft Entra ID) authentication flow is implemented as a pluggable **OAuth2/OIDC provider** within DataGerry's extensible authentication framework. The backend is entirely housed in `cmdb/security/auth/` and exposed via REST endpoints in `cmdb/interface/rest_api/routes/auth_routes.py`.

```mermaid
flowchart TD
    A[Frontend Login Page] -->|GET /rest/auth/entra_id/authorize| B[get_entra_id_authorize]
    B --> C[EntraIDAuthenticationProvider.get_login_url]
    C --> D[Microsoft Login Page redirect URL]
    D --> E[User authenticates at Microsoft]
    E -->|redirect with code + state| F[GET /rest/auth/entra_id/callback]
    F -->|redirect to /auth?code=...| G[Angular Frontend]
    G -->|POST /rest/auth/entra_id/login with code| H[post_entra_id_login]
    H --> I[EntraIDAuthenticationProvider.authenticate]
    I --> J[exchange_code_for_tokens - Microsoft token endpoint]
    J --> K[get_user_info - Microsoft Graph API]
    K --> L[validate_token - decode JWT claims]
    L --> M[_extract_roles_from_token]
    M --> N[_map_roles_to_group]
    N --> O{User exists in DB?}
    O -->|Yes - sync group if changed| P[Update CmdbUser]
    O -->|No - auto-provision| Q[Insert CmdbUser]
    P --> R[generate_token_with_params]
    Q --> R
    R --> S[LoginResponse with JWT]
```

---

## File-by-File Breakdown

---

### 1. [`EntraIDAuthenticationProviderConfig`](cmdb/security/auth/providers/entra_id_auth_config.py:31)

**Purpose:** Configuration data model for the Entra ID provider.

**Key responsibilities:**
- Extends [`BaseAuthProviderConfig`](cmdb/security/auth/base_provider_config.py:27), which provides the `active` flag and dynamic `kwargs` assignment.
- Holds all OAuth2/OIDC connection parameters:
  - [`tenant_id`](cmdb/security/auth/providers/entra_id_auth_config.py:92): The Azure AD Tenant ID
  - [`client_id`](cmdb/security/auth/providers/entra_id_auth_config.py:94): Application (client) ID
  - [`client_secret`](cmdb/security/auth/providers/entra_id_auth_config.py:96): Client secret
  - [`redirect_uri`](cmdb/security/auth/providers/entra_id_auth_config.py:98): OAuth2 callback URI
  - [`authority`](cmdb/security/auth/providers/entra_id_auth_config.py:100): Defaults to `https://login.microsoftonline.com`
  - [`role_claim_name`](cmdb/security/auth/providers/entra_id_auth_config.py:102): JWT claim that contains roles (default: `roles`)
  - [`role_mapping`](cmdb/security/auth/providers/entra_id_auth_config.py:104): List of `{entra_role, group_id}` mappings
  - [`default_group`](cmdb/security/auth/providers/entra_id_auth_config.py:90): Fallback DataGerry group ID (default: `2`)
- [`DEFAULT_CONFIG_VALUES`](cmdb/security/auth/providers/entra_id_auth_config.py:51): Provides safe defaults used when settings are missing from the database.
- [`get_authorization_url()`](cmdb/security/auth/providers/entra_id_auth_config.py:126): Constructs `{authority}/{tenant_id}/oauth2/v2.0/authorize`
- [`get_token_url()`](cmdb/security/auth/providers/entra_id_auth_config.py:135): Constructs `{authority}/{tenant_id}/oauth2/v2.0/token`
- [`get_scopes()`](cmdb/security/auth/providers/entra_id_auth_config.py:144): Returns `['openid', 'profile', 'email', 'User.Read']`
- [`get_group_for_role(entra_role)`](cmdb/security/auth/providers/entra_id_auth_config.py:109): Case-insensitive lookup of a role name in the `role_mapping` list; returns `default_group` on miss.

---

### 2. [`EntraIDAuthenticationProvider`](cmdb/security/auth/providers/entra_id_auth_provider.py:49)

**Purpose:** Core provider logic for the Entra ID OAuth2/OIDC authentication flow.

**Extends:** [`BaseAuthenticationProvider`](cmdb/security/auth/base_authentication_provider.py:35)

**Key class-level flags:**
- [`PASSWORD_ABLE = False`](cmdb/security/auth/providers/entra_id_auth_provider.py:63): No password-based login supported.
- [`EXTERNAL_PROVIDER = True`](cmdb/security/auth/providers/entra_id_auth_provider.py:64): Treated as external; respects the `enable_external` auth setting.
- [`PROVIDER_CONFIG_CLASS = EntraIDAuthenticationProviderConfig`](cmdb/security/auth/providers/entra_id_auth_provider.py:65): Links to its config class.

**Core methods:**

| Method | Description |
|--------|-------------|
| [`_create_oauth_session()`](cmdb/security/auth/providers/entra_id_auth_provider.py:83) | Creates an `authlib` `OAuth2Session` with `client_id`, `client_secret`, and `client_secret_post` auth method |
| [`get_authorization_url(redirect_uri, state)`](cmdb/security/auth/providers/entra_id_auth_provider.py:96) | Returns `(authorization_url, state)` tuple using authlib's `create_authorization_url()` |
| [`exchange_code_for_tokens(code, redirect_uri)`](cmdb/security/auth/providers/entra_id_auth_provider.py:121) | Directly POSTs to the Microsoft token endpoint (stateless — no session between steps). Raises `AuthenticationError` on HTTP errors or error fields in JSON |
| [`validate_token(id_token)`](cmdb/security/auth/providers/entra_id_auth_provider.py:180) | Decodes the JWT payload (Base64url decode) **without cryptographic re-verification** (rationale: server-to-server exchange is already trusted) |
| [`get_user_info(access_token)`](cmdb/security/auth/providers/entra_id_auth_provider.py:222) | Calls `https://graph.microsoft.com/v1.0/me` with the access token |
| [`_extract_roles_from_token(id_token_claims)`](cmdb/security/auth/providers/entra_id_auth_provider.py:270) | Reads the `role_claim_name` field from decoded JWT claims |
| [`_map_roles_to_group(roles)`](cmdb/security/auth/providers/entra_id_auth_provider.py:289) | Iterates roles to find first non-default group mapping; falls back to `default_group` |
| [`_get_user_email(user_info, id_token_claims)`](cmdb/security/auth/providers/entra_id_auth_provider.py:436) | Waterfall: `mail` → `userPrincipalName` → `email` claim → `upn` claim |
| [`is_active()`](cmdb/security/auth/providers/entra_id_auth_provider.py:458) | Delegates to `config.active` |
| [`get_login_url()`](cmdb/security/auth/providers/entra_id_auth_provider.py:467) | Generates a fresh `secrets.token_urlsafe(32)` state and returns the full authorization URL |

**[`authenticate(user_name, password, authorization_code)`](cmdb/security/auth/providers/entra_id_auth_provider.py:309) — main authentication flow (6 steps):**

1. Exchange the `authorization_code` for `access_token` + `id_token`
2. Call Microsoft Graph `/v1.0/me` to get user attributes
3. Decode `id_token` JWT to extract claims (roles, email, etc.)
4. Extract `userPrincipalName` as the primary login identifier; email as secondary
5. Map extracted roles → DataGerry `group_id`
6. **Find or create** the `CmdbUser`:
   - If existing: sync `group_id` if changed (calls [`update_user`](cmdb/security/auth/providers/entra_id_auth_provider.py:400))
   - If new: auto-provisions with `user_name`, `email`, `first_name`, `last_name`, `active=True`, `authenticator=EntraIDAuthenticationProvider`, `registration_time`

---

### 3. [`AuthModule`](cmdb/security/auth/auth_module.py:49)

**Purpose:** Central authentication orchestrator; manages all provider registrations and the login dispatch logic.

**EntraID-specific aspects:**
- [`__pre_installed_providers`](cmdb/security/auth/auth_module.py:54): `EntraIDAuthenticationProvider` is registered alongside `LocalAuthenticationProvider` and `LdapAuthenticationProvider`.
- [`__DEFAULT_SETTINGS__`](cmdb/security/auth/auth_module.py:62): Auto-generates default config entries for all installed providers, including EntraID, from `DEFAULT_CONFIG_VALUES`.
- [`__init_settings(auth_settings_values)`](cmdb/security/auth/auth_module.py:83): Merges DB-stored config with defaults; constructs `EntraIDAuthenticationProviderConfig(**config_dict)` for the provider's settings entry.
- [`get_provider('EntraIDAuthenticationProvider')`](cmdb/security/auth/auth_module.py:198): Instantiates a fully configured `EntraIDAuthenticationProvider` with injected `users_manager` and `security_manager`.
- [`login(user_name, password)`](cmdb/security/auth/auth_module.py:228): Not used for EntraID login (that uses a separate route); but the fallback loop does check `EXTERNAL_PROVIDER` + `enable_external` settings to skip external providers when disabled.

---

### 4. [`auth_routes.py` — REST API Endpoints](cmdb/interface/rest_api/routes/auth_routes.py:1)

Five routes are relevant to EntraID:

#### [`GET /providers/external`](cmdb/interface/rest_api/routes/auth_routes.py:365) — [`get_enabled_external_providers()`](cmdb/interface/rest_api/routes/auth_routes.py:366)
- **Public** (no auth required)
- Scans all installed providers with `EXTERNAL_PROVIDER=True`
- Returns names of only those with `config.active = True`
- Used by the login page to decide which external login buttons to show (e.g., "Sign in with Microsoft")

#### [`GET /entra_id/authorize`](cmdb/interface/rest_api/routes/auth_routes.py:412) — [`get_entra_id_authorize()`](cmdb/interface/rest_api/routes/auth_routes.py:413)
- **Public**
- Instantiates the provider via `AuthModule`, checks `is_active()`
- Calls [`provider.get_login_url()`](cmdb/security/auth/providers/entra_id_auth_provider.py:467) and returns the Microsoft authorization URL in a JSON body
- Frontend uses this URL to redirect the user to Microsoft login

#### [`GET /entra_id/callback`](cmdb/interface/rest_api/routes/auth_routes.py:446) — [`get_entra_id_callback()`](cmdb/interface/rest_api/routes/auth_routes.py:447)
- **Public**
- Microsoft redirects back here after the user authenticates
- Simply relays all query parameters (including `code` and `state`) to the Angular frontend via a redirect to `/auth?{params}`
- No token exchange happens here; the frontend is responsible for calling the next endpoint

#### [`POST /entra_id/login`](cmdb/interface/rest_api/routes/auth_routes.py:468) — [`post_entra_id_login()`](cmdb/interface/rest_api/routes/auth_routes.py:469)
- **Public**
- Receives `{ code: "..." }` from the Angular frontend
- Instantiates `UsersManager`, `SecurityManager`, `SettingsManager`, `AuthModule`
- Gets the `EntraIDAuthenticationProvider` and calls [`authenticate('', '', authorization_code=code)`](cmdb/security/auth/providers/entra_id_auth_provider.py:309)
- On success: calls [`generate_token_with_params()`](cmdb/interface/rest_api/routes/auth_routes.py:532) to issue a DataGerry JWT and returns a `LoginResponse`
- Handles: `AuthenticationProviderNotActivated` → 400, `AuthenticationProviderNotFoundError` → 400, `AuthenticationError` → 401, general exceptions → 500

#### [`GET /settings`](cmdb/interface/rest_api/routes/auth_routes.py:213) / [`POST /settings`](cmdb/interface/rest_api/routes/auth_routes.py:319) — Settings CRUD
- Authenticated admin-only routes to read/write the global auth settings document, which includes the EntraID provider `config` (tenant_id, client_id, client_secret, role_mapping, etc.)

---

### 5. [`CmdbAuthSettings`](cmdb/models/security_models/auth_settings.py:31)

**Purpose:** Model class for the stored auth settings document.

- Holds `providers: list[dict]` (each entry: `{class_name, config}`)
- [`get_provider_settings(class_name)`](cmdb/models/security_models/auth_settings.py:92): Looks up and returns the raw `config` dict for a given provider name; returns `None` if not found (triggers fallback to defaults in `AuthModule.get_provider()`)
- `enable_external: bool`: Global flag that gates all external providers including EntraID

---

### 6. [`BaseAuthenticationProvider`](cmdb/security/auth/base_authentication_provider.py:35) and [`BaseAuthProviderConfig`](cmdb/security/auth/base_provider_config.py:27)

**Purpose:** Abstract base contracts for all providers.

- [`BaseAuthProviderConfig.is_active()`](cmdb/security/auth/base_provider_config.py:60): Reads the `active` attribute
- [`BaseAuthenticationProvider.get_name()`](cmdb/security/auth/base_authentication_provider.py:113): Returns `cls.__qualname__` (e.g., `"EntraIDAuthenticationProvider"`) — used as the canonical string identifier across the system
- [`BaseAuthenticationProvider.authenticate()`](cmdb/security/auth/base_authentication_provider.py:72): Abstract method that EntraID overrides with its OAuth2 flow (adding the optional `authorization_code` parameter)

---

### 7. [`provider_errors.py`](cmdb/errors/provider/provider_errors.py:1) — Error Hierarchy

| Error Class | When Raised |
|-------------|------------|
| [`ProviderError`](cmdb/errors/provider/provider_errors.py:21) | Base class for all provider errors |
| [`AuthenticationError`](cmdb/errors/provider/provider_errors.py:51) | Token exchange fails, user can't be created, missing tokens, Graph API failure |
| [`AuthenticationProviderNotActivated`](cmdb/errors/provider/provider_errors.py:39) | Provider exists but `active=False` or `enable_external=False` |
| [`AuthenticationProviderNotFoundError`](cmdb/errors/provider/provider_errors.py:45) | Provider class name not in registered providers |
| [`GroupMappingError`](cmdb/errors/provider/provider_errors.py:33) | Defined for role/group mapping failures |

---

## End-to-End Data Flow Summary

```
Browser                 Backend                         Microsoft
  │                        │                               │
  │─ GET /entra_id/authorize──►│                               │
  │                        │─ get_login_url() ──────────────►│ (no request, builds URL)
  │◄── { authorization_url }──│                               │
  │                        │                               │
  │─ Redirects user browser to Microsoft ─────────────────►│
  │                        │                               │
  │◄── Redirect to /rest/auth/entra_id/callback?code=...───│
  │                        │                               │
  │── (backend relays) ──►/auth?code=...  (Angular)        │
  │                        │                               │
  │─ POST /entra_id/login { code }──►│                        │
  │                        │─ POST token endpoint ─────────►│
  │                        │◄── { access_token, id_token }──│
  │                        │─ GET /v1.0/me ─────────────────►│
  │                        │◄── { mail, givenName, ... }────│
  │                        │                               │
  │                        │ decode id_token (no sig verify)│
  │                        │ map roles → group_id           │
  │                        │ find/create CmdbUser in DB     │
  │                        │ issue DataGerry JWT            │
  │◄── LoginResponse ───────│                               │
```

---

## Notable Design Decisions

1. **Stateless token exchange**: [`exchange_code_for_tokens()`](cmdb/security/auth/providers/entra_id_auth_provider.py:121) uses a plain `requests.post()` instead of authlib's session-based exchange, avoiding the need for server-side state between the authorize and callback steps.
2. **No JWT signature verification**: [`validate_token()`](cmdb/security/auth/providers/entra_id_auth_provider.py:180) only decodes the JWT payload; cryptographic verification is intentionally deferred (server-to-server exchange is treated as trusted).
3. **Auto-provisioning**: New Entra ID users are automatically created in DataGerry on first login without any pre-registration requirement.
4. **Role-to-group sync**: On every subsequent login, the user's DataGerry `group_id` is updated if their Entra ID roles have changed, ensuring group membership stays in sync with the identity provider.
5. **Callback relay pattern**: The `/entra_id/callback` backend route acts purely as a relay — it passes the OAuth2 parameters to the Angular frontend, which then drives the final token exchange call. This keeps the token exchange server-side while letting the SPA manage navigation state.
