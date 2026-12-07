# Secure Email Authentication Gateway

This project provides a dependency-free Python command-line analyzer for raw email headers and a deployment runbook for SPF, DKIM, and DMARC. The analyzer summarizes results inserted by a receiving mail system. It does not claim to validate DNS records or cryptographic signatures itself.

## Run the analyzer

Requires Python 3.10 or later.

```powershell
python .\email_auth_gateway.py .\sample-headers.txt
python .\email_auth_gateway.py --json .\sample-headers.txt
Get-Content .\sample-headers.txt -Raw | python .\email_auth_gateway.py
```

The input can be just the header block or a full message; parsing stops at the header/body boundary. The report includes `Authentication-Results` and `Received-SPF`, with the authserv-id shown so you can identify which server made each claim.

### Interpret results

- SPF checks whether the connecting IP is allowed by the envelope sender domain's SPF policy. SPF can break during forwarding.
- DKIM verifies a signature using the public key published at `<selector>._domainkey.<signing-domain>`. The signature's `d=` domain matters for DMARC.
- DMARC checks whether at least one passing SPF or DKIM identity aligns with the visible `From:` domain. A pass for SPF/DKIM alone does not guarantee DMARC pass.
- Treat `Authentication-Results` as trustworthy only when it came from a known receiving system in the trusted mail path. An attacker can add a fake header to a sample.

## DNS and key setup runbook

You need an owned domain, DNS administrator access, and a mail provider or MTA configured to send for it. Replace all placeholders below with values from that provider. Do not publish example records unchanged.

### 1. Inventory every sender

List your mailbox provider, website/app mailer, ticketing/CRM tools, and any other service sending as your domain. Obtain each service's exact SPF include/IP guidance and DKIM selector/public key. Consolidate all SPF authorization into **one** TXT record at the domain apex; multiple SPF records cause a permanent error. SPF evaluation has a limit of 10 DNS-querying terms, so avoid sprawling include chains. See [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208).

Example only, if Google Workspace is your *only* sender:

```text
Name: @
Type: TXT
Value: v=spf1 include:_spf.google.com ~all
```

For other providers, use their published SPF guidance instead of copying this example. Move to `-all` after the sender inventory is complete and verified.

### 2. Generate and publish a DKIM key

Prefer the mail provider's DKIM key generator when using a hosted service; it supplies the selector, key size, and exact DNS value it expects. For a self-managed OpenDKIM-compatible signing setup, generate a 2048-bit RSA key locally with OpenSSL:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\generate_dkim_key.ps1 -Selector mail2026 -OutputDirectory .\private-dkim
```

The helper writes an RSA private key and a DNS TXT value. Keep the private key secret and readable only by the signing service. The generated public value is the `p=` key material for a TXT record; an example record shape is:

```text
Name: mail2026._domainkey.example.com
Type: TXT
Value: v=DKIM1; k=rsa; p=<base64-public-key>
```

The selector here is `mail2026`; substitute the selector and key material generated for your actual signer. Configure the MTA/provider to sign outgoing mail with that selector and a `d=` signing domain aligned with your visible From domain. Do not send a private key to DNS or commit it to source control.

### 3. Start DMARC in monitoring mode

Create a mailbox to receive aggregate reports (for example, `dmarc-reports@example.com`) and publish:

```text
Name: _dmarc.example.com
Type: TXT
Value: v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com; adkim=r; aspf=r
```

Use a report address you control. Check whether the report destination needs its own external-report authorization record. DMARC relaxed alignment (`r`) is a practical starting point. Review aggregate reports for all legitimate sending sources, SPF/DKIM results, and alignment; fix unauthorized or misaligned services before enforcement.

### 4. Validate, then enforce gradually

Send test messages through each legitimate service to an external mailbox. Inspect the received raw headers and verify that a trusted receiver reports `spf=pass`, `dkim=pass`, and `dmarc=pass`; confirm the passing SPF/DKIM domain aligns with `From:`. Feed the headers to this CLI. Check DNS TXT records independently with your DNS provider or `nslookup -type=TXT`.

After reports show all legitimate sources are aligned for an observation period, move to `p=quarantine`, monitor delivery and reports, then move to `p=reject` when confident. Keep report monitoring active. The current DMARC standard is [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989); its `pct` tag has been removed, so this runbook omits the older `pct=100` parameter. DMARC policy controls receivers that honor it; it does not replace secure account access, outbound abuse controls, or TLS.

Google Workspace has provider-specific steps for [DKIM](https://knowledge.workspace.google.com/admin/security/set-up-dkim) and [DMARC](https://knowledge.workspace.google.com/admin/security/set-up-dmarc); use your own mail provider's instructions if it differs.

## Example input

```text
From: Billing <billing@example.com>
Authentication-Results: mx.receiver.test; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com
Received-SPF: pass (mx.receiver.test: domain of example.com designates 192.0.2.1 as permitted sender)
```

This is synthetic example data. An `Authentication-Results` header alone is not proof if its source is untrusted.

## Scope and deployment status

The analyzer is ready to run locally. DNS publication, outbound signing, and DMARC enforcement require domain ownership, mail-provider configuration, and access to DNS; none are assumed here. There is no live domain configuration or external deployment performed by this deliverable.
