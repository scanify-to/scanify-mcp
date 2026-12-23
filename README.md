# Scanify MCP server

Safety checks for AI agents, run before they open a link or a file, run a command, sign in, or pay.

Agents spot phishing when you ask them to. Give one an inbox and a routine task, though, and it will often type the password anyway, because it judges the page after it has already opened it ([1Password's SCAM benchmark](https://1password.com/blog/ai-agent-security-benchmark), Feb 2026). This server gives the agent a check to run first, with an answer it can act on: `ALLOW`, `REVIEW` or `BLOCK`, the reasons, and what to tell the user.

## Tools

| Tool | When the agent should call it |
| --- | --- |
| `check_link` | Before opening, fetching or clicking any link from an email, message, document, search result or web page |
| `check_before_login` | Right before typing a password, one-time code or sign-in details. Pass the brand it expects ("PayPal") |
| `check_before_payment` | Right before entering card details or confirming a payment |
| `check_links_in_text` | Before acting on an email or message. Checks every link. The hosted server also points out wording that scams use |
| `check_file` | Before opening or running a download or attachment, up to 32 MB |
| `check_code` | Before running a command or script from a web page, message or README. Free |
| `check_markdown` | Before following or installing a README, AI skill or rules file. Finds hidden orders aimed at an AI. Free |
| `check_qr_code` | Before anyone scans a QR code: reads it from a picture and checks where it leads |
| `check_ip_address` | When an IP address turns up in a log, an email or a sign-in alert |
| `check_data_breach` | When the user asks whether their email address has leaked |
| `my_ip_address` | To see the public IP address the app connects from. Free |
| `generate_password` | Instead of making up a password itself. Free |
| `make_qr_code` | To make a QR code for a link or a short text. Free |
| `report_outcome` | Once it knows what happened after a sign-in or payment check. Free |

What the checks look at:

- **Whose page it is.** For a sign-in, whether the page is on a domain the expected brand really uses. A PayPal sign-in page on any other domain is a `BLOCK`.
- **The page itself.** It's opened in a sandbox, never on your machine. The check reports what it asks for (password, card number, one-time code, recovery phrase), where its form sends it, which brand it claims to be, and any text hidden from people but written for AI agents.
- **The link.** Domain age, look-alike names (`paypa1`, `rnicrosoft`), redirects and short links, the certificate.
- **What other checks saw.** If another caller's sign-in check caught a site asking for a PayPal password, everyone who checks that site in the next 7 days is warned.
- **Files.** Antivirus engines and Scanify's own file analysis. The hosted server downloads the file from the address you give and can't see files on your computer. The local server can also check a file by its path.
- **Code and Markdown.** Read with Scanify's own rules, which aren't part of this repository. With a local install, the text you check is sent to `mcp.scanify.to`, read in memory and not kept.

Passwords and QR codes are made on the machine the server runs on and aren't kept. An email address you check goes to [LeakCheck](https://leakcheck.io), the breach database, and Scanify doesn't keep it. Country and network data is [IP Geolocation by DB-IP](https://db-ip.com).

Two things it does differently from scanners built on VirusTotal or urlscan:

- **Your links stay private.** Links and files are never sent to third-party scanners. Those services publish what they scan, and researchers keep finding password-reset links, invoices and documents in their public results ([The Silent Spill](https://arxiv.org/abs/2602.21826), 2026). For the history feature, Scanify keeps only the domain name, never the full link.
- **One-time links still work afterwards.** Opening a password reset, magic sign-in link or one-click unsubscribe is enough to use it up, and that's why mail scanners keep breaking sign-in emails. Scanify recognises these links and checks the site without opening the link. You can choose with `visit`: `auto` (the default), `never` or `always`.

## Connect

No install needed: point your client at the hosted server. There are two addresses with the same tools.

**Signed in, on your Scanify credits.** Use `https://mcp.scanify.to/account`. Your client asks you to sign in to Scanify once, and checks come out of your API & MCP credits, the same ones Web Guardian and the API use. A new account includes 1,000; more are $7 per 10,000.

```json
{
  "mcpServers": {
    "scanify": {
      "transport": "streamable-http",
      "url": "https://mcp.scanify.to/account"
    }
  }
}
```

In Claude Code: `claude mcp add --transport http scanify https://mcp.scanify.to/account`, then `/mcp` and Authenticate. In Antigravity, the field is `serverUrl` instead of `url`. In Claude and ChatGPT, add the address as a custom connector.

**Free, no sign-in.** Use `https://mcp.scanify.to/mcp`:

```json
{
  "mcpServers": {
    "scanify": {
      "transport": "streamable-http",
      "url": "https://mcp.scanify.to/mcp"
    }
  }
}
```

In Claude Code: `claude mcp add --transport http scanify https://mcp.scanify.to/mcp`

Without signing in, each user gets 50 link checks, 10 page checks and 1 file check a day. A [Scanify key](https://scanify.to/app#/developers) works on either address; send it as `Authorization: Bearer sfy_...`. It spends the same credits as signing in.

With an account, a link, QR code, IP address or email address costs 1 credit, a page check 3 and a file 5. Checking the same link again within 10 minutes is free, and so is the same page check within 2 minutes. A signed-in agent can spend up to 300 credits an hour on a free account and 1,000 on Pro, so one stuck in a loop can't use up your credits.

### Run it locally

Install Git and Node.js 22 or later, then run:

```sh
git clone https://github.com/techkar1m/scanify-mcp.git
cd scanify-mcp
npm ci
```

From the same folder, print the MCP configuration with the absolute paths for your computer:

```sh
node -p "JSON.stringify({mcpServers:{scanify:{command:process.execPath,args:[require.resolve('./src/index.js')]}}},null,2)"
```

Add the printed `scanify` entry to your client's `mcpServers` settings and reconnect. Ask it to use `check_link` on `https://example.com` to confirm the connection. For higher limits, add your own `SCANIFY_API_KEY` to the entry's `env` object.

## Running the hosted server yourself

`node src/http.js` serves the same tools over Streamable HTTP. Its settings are in [HOSTING.md](https://github.com/techkar1m/scanify-mcp/blob/main/HOSTING.md).

## Example answers

```
BLOCK: Do not enter a password or sign-in details here. This page is on paypa1-secure.com, which is not
PayPal's own domain (PayPal uses paypal.com, paypal.me, paypalobjects.com). Tell the user this looks like
a fake PayPal sign-in page.
Brand: expected paypal; page is NOT on its domains (paypal.com, paypal.me, paypalobjects.com)
Link check: high (55/100) on paypa1-secure.com: Digits used to imitate "paypal" in the domain name; Very new domain (3 days old)
safe_to_enter: no
```

```
ALLOW: No red flags found (risk 0/100, safe)
Link: https://myapp.supabase.co/auth/v1/verify?token=...&type=recovery
Domain: supabase.co, registered 2,190 days ago, certificate valid
Not opened: it carries a "token" parameter, so opening it could use it up. Only the site it belongs to was checked.
```

## Settings

| Variable | Default | |
| --- | --- | --- |
| `SCANIFY_API_KEY` | none | Optional key from scanify.to |
| `SCANIFY_API_URL` | `https://scanify.to/api/v1` | For testing against another server |
| `SCANIFY_MCP_URL` | `https://mcp.scanify.to/mcp` | Where code and Markdown are sent to be read |

The password word list is the [EFF large wordlist](https://www.eff.org/dice) (CC BY 3.0).

The full API, response fields and limits are documented at [scanify.to/developers/agents](https://scanify.to/developers/agents).

## Author

Built and maintained by [Karim Al Anani](https://scanify.to/karim-al-anani), founder of [Scanify](https://scanify.to).

## Licence

MIT, for the code in this repository. It doesn't cover the rules behind `check_code`, `check_markdown` and the wording check, which aren't included.
