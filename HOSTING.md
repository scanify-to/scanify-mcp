# Running the hosted server

`node src/http.js` serves Streamable HTTP (stateless) on `POST /mcp` and `POST /account`, plus `GET /health`. There are three ways in:

- **`/mcp` with no token: the free tier.** Each user, told apart by IP address, gets a daily allowance, and all free use together has a daily cap. The checks run on `SCANIFY_API_KEY`. Past the allowance, the answer points to `/account`.
- **Signed in with Scanify (`/account`, or `/mcp` with a token).** `/account` with no token answers 401 with a `WWW-Authenticate` header that points to `/.well-known/oauth-protected-resource/account`, so the client starts "sign in with Scanify" (OAuth 2.1 with PKCE, served by the Scanify app at `/oauth/*`; clients identify themselves with a client metadata document, or register dynamically if they don't have one). The server checks each token at the app's `/oauth/introspect` with the partner key, and caches the result for a minute. Checks then go to the API on the partner key with the header `X-Scanify-On-Behalf-Of: <token>`, and the API bills the signed-in account's credits, up to an hourly limit per connected agent (`AGENT_FREE_PER_HOUR` and `AGENT_PRO_PER_HOUR` on the app, default 300 and 1,000). A token alone does nothing at the API.
- **A Scanify key (`sfy_...`):** the checks run on that key and count against its plan, on either address.

Free calls carry a hash of the end user's address, so Scanify's sightings count people rather than one key.

| Variable | |
| --- | --- |
| `PORT` | Default 3002 |
| `SCANIFY_API_KEY` | The partner key that free and signed-in calls run on. Its key id must be listed in `API_PARTNER_KEY_IDS` on the API. Without it, there's no free tier and no sign-in |
| `MCP_PUBLIC_URL` | This server's public address, used in the sign-in metadata. Default `https://mcp.scanify.to`. The app must list the same address (its `MCP_PUBLIC_URL`, or `MCP_RESOURCE_URLS`) or it refuses to issue tokens for it |
| `SCANIFY_AUTH_URL` | The Scanify app that signs people in. Default: the origin of `SCANIFY_API_URL` |
| `FREE_LINK_CHECKS_PER_DAY` | Default 50 per user |
| `FREE_PAGE_CHECKS_PER_DAY` | Default 10 per user |
| `FREE_FILE_CHECKS_PER_DAY` | Default 1 per user. A check that ends without an answer is given back, up to five tries |
| `FREE_TOTAL_PER_DAY` | Default 10,000 for all free users together. A page check counts as 5, a file as 10 |
| `LOCAL_CALLS_PER_HOUR` | Default 300 per user, signed in or not, for the tools that run on this server: `check_code`, `check_markdown`, `check_links_in_text`, `generate_password` and `make_qr_code` |
| `SCANIFY_API_URL` | Default `https://scanify.to/api/v1` |
