# V-Social LinkedIn owner portal

This is **unconfigured source**, not a connected account or deployed backend. It cannot publish posts. The static GitHub Pages app does not receive any LinkedIn token.

## Prerequisites and control plane
1. Create a LinkedIn developer app at https://www.linkedin.com/developers/apps and complete the required LinkedIn Page association/verification if LinkedIn requests it. Enable **Sign In with LinkedIn using OpenID Connect** and **Share on LinkedIn**. The requested scopes are `openid profile w_member_social` (identity + future member-share authorization; not an organization grant).
2. Choose a real HTTPS Worker hostname and a Cloudflare Access self-hosted application for that hostname (entire path including callback). Set an allow policy only for the owner's verified email address, no bypass/Everyone/service token. Set short sessions, require identity verification, and disable caching. Test that a different account and direct alternate hostname cannot access it. If Access cannot be provisioned, do not deploy publicly.
3. Register **exactly** `https://<REAL_WORKER_HOST>/oauth/linkedin/callback` in LinkedIn Auth redirect URLs. No wildcard, localhost or GitHub Pages callback in production. All OAuth input is sent to official LinkedIn endpoints only.
4. Use the Cloudflare CLI `cf` documented configuration (not a Pages deployment). Create a dedicated D1 database using the Cloudflare account's approved free resources; apply schema.sql to it. Substitute the dedicated UUID, PUBLIC_ORIGIN (no trailing slash), ACCESS_ISSUER (https://TEAM.cloudflareaccess.com, no slash), and ACCESS_AUDIENCE from the Access app into the template. Do not commit any owner email, credential or real configuration to this public repository.
5. Set the Worker secret bindings OWNER_EMAIL, LINKEDIN_CLIENT_ID, LINKEDIN_CLIENT_SECRET and TOKEN_ENCRYPTION_KEY_B64 (32 random bytes, base64/base64url). Supply them via Cloudflare's secret input directly, never chat, GitHub Pages, logs or source. Generate your own encryption key securely; preserve it in an approved secret manager. Disable request URL/access logging and invocation logs for this hostname, including callback query parameters. Do not enable tracing of OAuth fetch bodies or authorization headers. Do not rotate the encryption key casually; disconnect and reconnect is the safe recovery path if lost.
6. Run the tests (node >=22: `node --test tests/linkedin-oauth.test.mjs` from repository root); deploy only once the real Access app, D1 schema, bindings and secret setup are confirmed. Confirm unauthorized requests receive no account information, authorized owner sees "Not connected", completed real consent displays "Connected", and the exact callback path redirects cleanly without a token in the response. Confirm reconnect/disconnect and verify ciphertext only in the database with a restricted admin view (do not dump data to logs).
7. Only then populate the optional LinkedIn Owner Portal URL in the public Pages config and deploy the public UI. The button opens the protected Worker, not a client-side LinkedIn authorization flow.

## Design and limitations
- All routes require a cryptographically verified Cloudflare Access RS256 JWT with exact team issuer, app audience, owner email, expiry and subject; the configured HTTPS host must match, even on requests directly to an alternate hostname.
- State and separate secure session-cookie nonce are random, hashed, expire in ten minutes, linked to the authenticated Access subject, and atomically consumed using SQLite DELETE RETURNING. The OAuth start/disconnect forms also check exact same-origin POST. Access cookies must still be valid on the callback. New start supersedes previous pending state.
- Token exchange, OIDC UserInfo, AES-256-GCM encryption (unique random IV + provider/owner associated data), and persistence are server-side. No access/refresh/ID tokens exposed or persisted in Pages, localStorage or frontend responses. No refresh token used. Expired authorization shows reconnect. A failed authorization does not erase existing connection. Disconnect removes local token/state only; to revoke LinkedIn consent at provider, remove V-Social in LinkedIn account settings.
- No publisher route or job is implemented. Publishing has its own approval, scope, UI and audit requirements. No Instagram/X connection in this release.
- Automated tests are synthetic and use in-memory fake network/storage. Live Cloudflare Access, D1, deployment configuration and LinkedIn developer approval/consent are separate acceptance requirements.

## Official references
- [LinkedIn authorization code flow](https://learn.microsoft.com/en-us/linkedin/shared/authentication/authorization-code-flow)
- [LinkedIn Share](https://learn.microsoft.com/en-us/linkedin/consumer/integrations/self-serve/share-on-linkedin)
- [LinkedIn OIDC](https://learn.microsoft.com/en-us/linkedin/consumer/integrations/self-serve/sign-in-with-linkedin-v2)
- [Cloudflare Access JWT validation](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/)
- [Cloudflare typed CLI config](https://developers.cloudflare.com/cf/projects/cloudflare-config/)
- [Cloudflare D1 binding](https://developers.cloudflare.com/d1/tutorials/build-an-api-to-access-d1/)
