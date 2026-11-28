# Runbook: User-reported phishing email

## Trigger

- User reports a suspicious email (report button / ticket / forward to SOC)
- Mail gateway flags: SPF/DKIM/DMARC fail, suspicious attachment, URL rewrite hit

## Triage (10-15 min)

1. **Headers first** (the body lies, headers don't):
   - `Received` chain — real sending server vs claimed sender
   - SPF/DKIM/DMARC results — any `fail`/`softfail` on a "known" sender = spoof
   - `Reply-To` different from `From` — classic BEC move
2. **Links**: hover/extract the real URLs. Look for: lookalike domains
   (paypa1.com, arnazon.com), URL shorteners, IP-literal hosts, odd TLDs.
   Never open in a browser — detonate in a sandbox or check reputation
   (VirusTotal, urlscan.io).
3. **Attachments**: extension tricks (`invoice.pdf.exe`), archives with
   password in the body ("open with 1234" = AV evasion), Office docs with macros.
4. **Scope**: search the mail system — who else got the same subject/sender/hash?
   One user = report; fifty users = campaign, priority up.
5. **Did anyone click?** Ask the reporter directly. Clicked + entered creds =
   account compromise path, not just phishing.

## Verdict

- Legit newsletter with bad formatting -> false positive, close, tell the user.
- Spoofed sender + credential link -> **true positive, P3** (P2 if creds entered,
  P2/P1 if attachment executed — then treat as malware on that host).

## Escalate to L2 with

- full headers, sender IP, URLs, attachment hash (SHA256)
- recipient list (scope), click status per user
- requested: block sender/domain/URL at the gateway, force password reset for
  clickers, pull the email from all mailboxes, EDR check on hosts that opened
  attachments

## Document

Add a line to `incident-register.csv`. If it's a campaign, one incident with
the recipient list attached, not fifty separate lines.
