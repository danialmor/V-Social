# V-Social

A VERTEX workspace for planning, composing, previewing and scheduling content across social channels, with explicit human review before external publication.

## v0.1.0 — prototype
- Responsive, iPad-friendly workspace with composer, channel previews, campaign queue, calendar and account status.
- Drafts, review state and proposed schedule dates are kept in the current browser session. Export a JSON copy for later development; no credentials or real account data are collected.
- Each network is a prospective integration, not a connected publishing account. No real posts or scheduled publishing jobs are sent by this prototype.

## Next stages
1. Secure account connection service with platform OAuth, least-privilege scopes and encrypted server-side token storage (never in GitHub or the browser).
2. Channel-specific content validation and preview, media upload and access control.
3. Explicit review/approval of content, destination, and schedule; idempotent job runner and delivery evidence.
4. Content calendar, per-channel analytics and auditable publication history.

## Run
Open `index.html` in a browser or enable GitHub Pages from main / root. The public preview is demonstrative; avoid entering confidential content. No paid dependency.
